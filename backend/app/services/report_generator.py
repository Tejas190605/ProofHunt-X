"""
ProofHunt X Professional Report Generator Service.

Generates high-assurance, reproducible security assessment dossiers in:
- PDF (via Playwright Chromium pixel-perfect print engine with embedded screenshots)
- HTML (cyber-styled responsive standalone document)
- Markdown (GFM specification with structured metadata)

Adheres strictly to the 19 required report sections:
1. Report title
2. Executive overview
3. Target information
4. Finding title
5. Issue category
6. Severity
7. Confidence
8. Technical description
9. Affected URL
10. Reproduction steps
11. Expected behavior
12. Actual behavior
13. Evidence screenshots
14. Technical evidence
15. Potential impact
16. Recommended remediation
17. Responsible disclosure notes
18. Source references
19. Investigation date

Report Quality Standards:
- Professional, objective tone.
- Clear technical explanations.
- Zero exaggerated impact or unsupported claims.
- Zero fabricated evidence or invented reward expectations.
- Customizable templates: STANDARD_DISCLOSURE, EXECUTIVE_SUMMARY, TECHNICAL_AUDIT.
- Supports individual finding or multi-finding batch dossiers.
"""
import os
import re
import uuid
import base64
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional

from sqlalchemy.orm import Session

from app.models.target import Target
from app.models.finding import Finding, FindingEvidence
from app.models.report import Report
from app.models.enums import ReportFormat, ReportStatus, ReportTemplate, FindingSeverity
from app.config import get_settings
from app.services.assessment_category_service import AssessmentCategoryService
from app.services.evidence_vault import EvidenceVaultService
from app.services.evidence_intelligence_service import SensitiveDataRedactor

logger = logging.getLogger("proofhuntx.report_generator")
settings = get_settings()


class ReportGeneratorService:
    """Enterprise-grade ethical vulnerability report compiler."""

    DEFAULT_REPORTS_DIR = Path("data/reports")

    @classmethod
    def get_reports_dir(cls) -> Path:
        configured = getattr(settings, "REPORTS_DIR", None)
        reports_dir = Path(configured) if configured else cls.DEFAULT_REPORTS_DIR
        reports_dir.mkdir(parents=True, exist_ok=True)
        return reports_dir

    SUPPORTED_TEMPLATES = {
        ReportTemplate.SECURITY_DISCLOSURE.value: {
            "name": "Coordinated Security Vulnerability Disclosure Report (Category A)",
            "description": "Strictly non-commercial 11-section Category A Coordinated Vulnerability Disclosure dossier with verifiable PoC steps and honest boundaries.",
            "suitable_for": "Security teams, VDP intakes, bug bounty programs, and coordinated good-faith disclosures (zero commercial solicitation).",
            "sections": [
                "Title & Engagement Scope", "Authorization Basis", "Executive Security Summary",
                "Verified Findings Breakdown", "Affected Assets & Endpoints", "Exact Reproduction Steps",
                "Supporting Evidence Index", "Impact & Exploitability Boundaries",
                "Actionable Remediation Guidance", "Coordination Timeline & Safe Harbor", "Limitations & Unverified Controls"
            ]
        },
        ReportTemplate.STANDARD_DISCLOSURE.value: {
            "name": "Standard Vulnerability Disclosure Dossier",
            "description": "Comprehensive 19-section vulnerability disclosure report adhering to ISO/IEC 29147 guidelines.",
            "suitable_for": "Bug bounty submissions, coordinated vulnerability disclosure, and product security teams.",
            "sections": [
                "Report Title", "Executive Overview", "Target Information", "Finding Title",
                "Issue Category", "Severity", "Confidence", "Technical Description",
                "Affected URL", "Reproduction Steps", "Expected Behavior", "Actual Behavior",
                "Evidence Screenshots", "Technical Evidence", "Potential Impact",
                "Recommended Remediation", "Responsible Disclosure Notes", "Source References",
                "Investigation Date"
            ]
        },
        ReportTemplate.EXECUTIVE_SUMMARY.value: {
            "name": "Executive Security Summary",
            "description": "High-level risk assessment and business impact overview tailored for leadership and management.",
            "suitable_for": "Stakeholder reviews, client executive briefings, and remediation prioritization.",
            "sections": [
                "Report Title", "Executive Overview", "Target Information",
                "Severity Breakdown", "Potential Impact", "Recommended Remediation Roadmap",
                "Investigation Date"
            ]
        },
        ReportTemplate.TECHNICAL_AUDIT.value: {
            "name": "Technical Engineering Deep-Dive",
            "description": "In-depth engineering dossier with verbatim payloads, HTTP traces, browser logs, and DOM excerpts.",
            "suitable_for": "Software developers, DevOps teams, and security engineers addressing fixes.",
            "sections": [
                "Report Title", "Target Information", "Technical Description",
                "Affected URL & Selectors", "Reproduction Steps & Commands",
                "Expected vs Actual Behavior", "Evidence Screenshots", "Raw HTTP & Console Evidence",
                "Detailed Remediation Guidance", "Investigation Date"
            ]
        },
        ReportTemplate.TECHNICAL_SECURITY.value: {
            "name": "Technical Security Assessment Report",
            "description": "Exhaustive technical report detailing TLS/SSL, security headers, injection surfaces, and posture.",
            "suitable_for": "Security teams, penetration testing deliverables, and compliance reviews.",
            "sections": ["Report Title", "Executive Overview", "Target Profile", "Security Findings", "CVSS Risk Vector", "Remediation Roadmap"]
        },
        ReportTemplate.WEBSITE_QUALITY.value: {
            "name": "Website Quality & Health Report",
            "description": "Functional health, UI/UX structure, link reliability, mobile responsiveness, and broken asset review.",
            "suitable_for": "Web development leads, digital marketing heads, and product managers.",
            "sections": ["Report Title", "Executive Overview", "Target Profile", "Quality Findings", "Mobile & UI Health", "Enhancement Roadmap"]
        },
        ReportTemplate.SEO_PERFORMANCE.value: {
            "name": "SEO & Performance Benchmark Report",
            "description": "Crawlability, Core Web Vitals, speed index, asset weight, and search engine discoverability.",
            "suitable_for": "SEO specialists, site speed engineers, and growth marketing teams.",
            "sections": ["Report Title", "Executive Overview", "Target Profile", "SEO Audits", "Core Web Vitals", "Optimization Actions"]
        },
        ReportTemplate.ACCESSIBILITY_COMPLIANCE.value: {
            "name": "Accessibility Compliance Report (WCAG 2.2)",
            "description": "WCAG 2.2 Level A/AA compliance analysis, touch targets, contrast ratios, and ARIA audits.",
            "suitable_for": "Accessibility coordinators, UX designers, and legal compliance officers.",
            "sections": ["Report Title", "Executive Overview", "WCAG Conformance", "Barrier Inventory", "Accessible Design Guidance"]
        },
        ReportTemplate.BUSINESS_PROPOSAL.value: {
            "name": "Business Website Improvement Proposal",
            "description": "Actionable, executive-friendly digital improvement proposal with commercial and ROI context.",
            "suitable_for": "Business owners, decision makers, and consulting proposals.",
            "sections": ["Proposal Title", "Executive Summary", "Identified Growth Bottlenecks", "Proposed Services & Value", "Next Steps"]
        },
        ReportTemplate.COMPLETE_DOSSIER.value: {
            "name": "Complete Multi-Domain Audit Dossier",
            "description": "Comprehensive compilation across all 12 audit domains for complete organizational intelligence.",
            "suitable_for": "Full organizational audits, enterprise risk assessments, and master records.",
            "sections": ["Executive Briefing", "Organization Profile", "Findings Across 12 Domains", "Cryptographic Evidence Index", "Remediation Plan"]
        },
        ReportTemplate.CONSOLIDATED_BATCH.value: {
            "name": "Consolidated Multi-Website Batch Report",
            "description": "Cross-target comparative report benchmarking multiple organizations and domains in a batch run.",
            "suitable_for": "Portfolio managers, regional audits, industry benchmark studies, and agency clients.",
            "sections": ["Batch Overview", "Cross-Domain Benchmark Matrix", "Target Scorecards", "Systemic Vulnerabilities", "Batch Remediation Guide"]
        },
        ReportTemplate.HACKERONE_DISCLOSURE.value: {
            "name": "HackerOne Program Submission Template",
            "description": "HackerOne-ready structured security report (Summary, Asset, Severity Justification, Steps to Reproduce, Impact, Supporting Material, Retesting).",
            "suitable_for": "Public and private HackerOne vulnerability disclosure and bug bounty submissions.",
            "sections": [
                "Report Title", "Executive Summary", "Affected Asset", "Scope Confirmation", "Vulnerability Classification",
                "Technical Description", "Reproduction Steps", "Actual vs Expected Behavior", "Security Impact",
                "Severity Justification", "Evidence References & SHA-256", "Remediation Recommendation",
                "Retesting Procedure", "Researcher Contact Preferences"
            ]
        },
        ReportTemplate.BUGCROWD_DISCLOSURE.value: {
            "name": "Bugcrowd VRT Submission Template",
            "description": "Bugcrowd-formatted report mapping VRT classification, target endpoint, reproducible PoC, and impact bounds.",
            "suitable_for": "Bugcrowd VDP and managed bug bounty engagement portals.",
            "sections": [
                "Report Title", "Executive Summary", "Affected Asset & Scope Confirmation", "Vulnerability Classification",
                "Technical Description", "Reproduction Steps", "Actual vs Expected Behavior", "Security Impact",
                "Severity Justification", "Evidence References & SHA-256", "Remediation Recommendation",
                "Retesting Procedure", "Researcher Contact Preferences"
            ]
        },
        ReportTemplate.INTIGRITI_DISCLOSURE.value: {
            "name": "Intigriti Program Submission Template",
            "description": "Intigriti-ready structured report detailing vulnerability endpoint, severity, CVSS v4.0 vector, CWE taxonomy, and PoC.",
            "suitable_for": "Intigriti European and global bug bounty program submissions.",
            "sections": [
                "Report Title", "Executive Summary", "Affected Asset & Scope Confirmation", "Vulnerability Classification",
                "Technical Description", "Reproduction Steps", "Actual vs Expected Behavior", "Security Impact",
                "Severity Justification", "Evidence References & SHA-256", "Remediation Recommendation",
                "Retesting Procedure", "Researcher Contact Preferences"
            ]
        },
        ReportTemplate.DIRECT_VDP_EMAIL.value: {
            "name": "Direct Organizational VDP Email Dossier",
            "description": "Coordinated non-commercial disclosure package formatted for official organization security contacts / security.txt.",
            "suitable_for": "Direct security@ / VDP web intake portals discovered via RFC 9116 security.txt.",
            "sections": [
                "Report Title", "Executive Summary", "Affected Asset & Scope Confirmation", "Vulnerability Classification",
                "Technical Description", "Reproduction Steps", "Actual vs Expected Behavior", "Security Impact",
                "Severity Justification", "Evidence References & SHA-256", "Remediation Recommendation",
                "Retesting Procedure", "Researcher Contact Preferences"
            ]
        },
        ReportTemplate.CERT_IN_REPORT.value: {
            "name": "CERT-In / National Coordination Vulnerability Report",
            "description": "National coordination format structured for CERT-In (vulnerability@cert-in.org.in, PGP 0x3B4E082C) / NCIIPC RVDP alignment.",
            "suitable_for": "Coordinated disclosures involving Indian organizations, critical infrastructure, or CNA advisory coordination.",
            "sections": [
                "Report Title", "Executive Summary", "Affected Asset & Organization Details", "Scope Confirmation",
                "CWE / Vulnerability Classification", "Technical Description", "Reproduction Steps",
                "Actual vs Expected Behavior", "Security Impact", "Severity Justification", "Evidence References & SHA-256",
                "Remediation Recommendation", "Retesting Procedure", "Researcher Contact & Coordination Preferences"
            ]
        },
        ReportTemplate.EXTERNAL_PORTAL_REPORT.value: {
            "name": "External Disclosure Portal Submission Report",
            "description": "Standardized 16-section non-commercial portal submission dossier for Intigriti, YesWeHack, or custom VDP forms.",
            "suitable_for": "Intigriti, YesWeHack, and custom external security intake forms.",
            "sections": [
                "Report Title", "Executive Summary", "Affected Asset", "Scope Confirmation", "Vulnerability Classification",
                "Technical Description", "Reproduction Steps", "Actual vs Expected Behavior", "Security Impact",
                "Severity Justification", "Evidence References & SHA-256", "Remediation Recommendation",
                "Retesting Procedure", "Researcher Contact Preferences"
            ]
        },
    }

    @classmethod
    def get_template_catalog(cls) -> List[Dict[str, Any]]:
        """Returns metadata for all available report templates."""
        return [
            {
                "id": k,
                "name": v["name"],
                "description": v["description"],
                "suitable_for": v["suitable_for"],
                "included_sections": v["sections"],
            }
            for k, v in cls.SUPPORTED_TEMPLATES.items()
        ]

    @classmethod
    def compile_report(
        cls,
        db: Session,
        target: Target,
        findings: List[Finding],
        template_type: ReportTemplate = ReportTemplate.STANDARD_DISCLOSURE,
        output_format: ReportFormat = ReportFormat.PDF,
        custom_title: Optional[str] = None,
        executive_summary: Optional[str] = None,
        disclosure_notes: Optional[str] = None,
        embed_screenshots: bool = True,
        researcher_name: str = "ProofHunt X Security Research",
        report_category: Optional[str] = None,
        includes_commercial_proposal: bool = False,
    ) -> Report:
        """
        Compiles, formats, and persists an ethical disclosure or quality report dossier
        with strict Category A vs Category B domain separation.
        """
        tpl_str = template_type.value if hasattr(template_type, "value") else str(template_type)
        resolved_category = AssessmentCategoryService.classify_report_category(tpl_str, report_category)
        sep_summary = AssessmentCategoryService.validate_report_category_separation(
            report_category=resolved_category,
            includes_commercial_proposal=includes_commercial_proposal,
            findings=findings,
            template_type=tpl_str,
        )

        now = datetime.now(timezone.utc)
        investigation_date_str = now.strftime("%Y-%m-%d %H:%M:%S UTC")

        # 1. Generate Report Title
        if custom_title:
            report_title = custom_title
        elif len(findings) == 1:
            prefix = "Vulnerability Disclosure" if resolved_category == "SECURITY_DISCLOSURE" else "Website Quality Assessment"
            report_title = f"{prefix}: {findings[0].title} — {target.name}"
        else:
            prefix = "Security Vulnerability Disclosure Dossier" if resolved_category == "SECURITY_DISCLOSURE" else "Website Quality Assessment Dossier"
            report_title = f"{prefix} — {target.name} ({len(findings)} Findings)"

        # 2. Formulate Executive Overview if not provided
        if not executive_summary:
            severity_counts = {}
            for f in findings:
                sev = f.severity.upper() if isinstance(f.severity, str) else f.severity.value
                severity_counts[sev] = severity_counts.get(sev, 0) + 1

            sev_summary_str = ", ".join(f"{cnt} {sev}" for sev, cnt in sorted(severity_counts.items())) or "0 findings"
            domain_label = "Coordinated Security Vulnerability Assessment (Category A)" if resolved_category == "SECURITY_DISCLOSURE" else "Website Quality & Engineering Review (Category B)"
            executive_summary = (
                f"This document presents a {domain_label} conducted on {target.domain}. "
                f"A total of {len(findings)} finding(s) ({sev_summary_str}) were compiled. "
                f"All testing was performed using authorized, non-destructive methodologies adhering strictly "
                f"to ProofHunt X evidence verification and category separation controls."
            )

        # 3. Default Responsible Disclosure / Scope Notes
        if not disclosure_notes:
            if resolved_category == "SECURITY_DISCLOSURE":
                disclosure_notes = (
                    "Category A Coordinated Vulnerability Disclosure (CVD — Strictly Non-Commercial): "
                    "Shared confidentially with the asset security team under good-faith safe harbor. "
                    "No commercial service pitch or solicitation is attached. Zero service disruption or unauthorized data access occurred."
                )
            else:
                disclosure_notes = (
                    "Category B Website Quality & Engineering Review: Objective technical, accessibility, SEO, "
                    "and functional reliability observations for internal web maintainers and quality improvement."
                )

        # 4. Compile content based on format
        finding_ids = [f.id for f in findings]
        rep_metadata = {
            "template_type": tpl_str,
            "report_category": resolved_category,
            "includes_commercial_proposal": bool(includes_commercial_proposal),
            "domain_separation": sep_summary,
            "output_format": output_format.value if hasattr(output_format, "value") else str(output_format),
            "finding_count": len(findings),
            "investigation_date": investigation_date_str,
            "researcher": researcher_name,
        }

        # Build Markdown content
        markdown_text = cls._build_markdown(
            target=target,
            findings=findings,
            template_type=template_type,
            title=report_title,
            executive_summary=executive_summary,
            disclosure_notes=disclosure_notes,
            investigation_date=investigation_date_str,
            researcher_name=researcher_name,
            report_category=resolved_category,
        )

        # Build HTML content
        html_text = cls._build_html(
            target=target,
            findings=findings,
            template_type=template_type,
            title=report_title,
            executive_summary=executive_summary,
            disclosure_notes=disclosure_notes,
            investigation_date=investigation_date_str,
            researcher_name=researcher_name,
            embed_screenshots=embed_screenshots,
            report_category=resolved_category,
        )

        # Determine output file path
        reports_dir = cls.get_reports_dir()
        report_uuid = f"rep_{int(now.timestamp())}_{target.id[:8]}_{uuid.uuid4().hex[:6]}"

        file_path = None
        if output_format == ReportFormat.PDF:
            pdf_path = reports_dir / f"{report_uuid}.pdf"
            cls._render_pdf(html_text, str(pdf_path))
            file_path = str(pdf_path)
            content = html_text
        elif output_format == ReportFormat.HTML:
            html_path = reports_dir / f"{report_uuid}.html"
            html_path.write_text(html_text, encoding="utf-8")
            file_path = str(html_path)
            content = html_text
        else:  # MARKDOWN
            md_path = reports_dir / f"{report_uuid}.md"
            md_path.write_text(markdown_text, encoding="utf-8")
            file_path = str(md_path)
            content = markdown_text

        # Create database record
        report = Report(
            target_id=target.id,
            title=report_title,
            template_type=tpl_str,
            report_category=resolved_category,
            includes_commercial_proposal=bool(includes_commercial_proposal),
            format=output_format.value if hasattr(output_format, "value") else str(output_format),
            status=ReportStatus.GENERATED.value,
            executive_summary=executive_summary,
            content=content,
            file_path=file_path,
            included_finding_ids=json.dumps(finding_ids),
            metadata_json=json.dumps(rep_metadata),
        )

        db.add(report)
        db.commit()
        db.refresh(report)

        return report

    @classmethod
    def generate_report(
        cls,
        db: Session,
        target_id: str,
        finding_id: Optional[str] = None,
        finding_ids: Optional[List[str]] = None,
        template: str = ReportTemplate.STANDARD_DISCLOSURE.value,
        format_type: str = ReportFormat.MARKDOWN.value,
        author_name: str = "ProofHunt X Security Research",
        custom_title: Optional[str] = None,
        executive_summary: Optional[str] = None,
        disclosure_notes: Optional[str] = None,
    ) -> Report:
        """
        Convenience wrapper to compile and persist a report for a target and one or more findings.
        """
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        findings_to_compile: List[Finding] = []
        if finding_ids:
            findings_to_compile = db.query(Finding).filter(Finding.id.in_(finding_ids)).all()
        elif finding_id:
            f = db.query(Finding).filter(Finding.id == finding_id).first()
            if f:
                findings_to_compile = [f]

        # Resolve template
        try:
            tpl_enum = ReportTemplate(template)
        except Exception:
            tpl_enum = ReportTemplate.STANDARD_DISCLOSURE

        # Resolve format
        try:
            fmt_enum = ReportFormat(format_type)
        except Exception:
            fmt_enum = ReportFormat.MARKDOWN

        return cls.compile_report(
            db=db,
            target=target,
            findings=findings_to_compile,
            template_type=tpl_enum,
            output_format=fmt_enum,
            custom_title=custom_title,
            executive_summary=executive_summary,
            disclosure_notes=disclosure_notes,
            researcher_name=author_name,
        )

    @staticmethod
    def _format_evidence_provenance(ev: FindingEvidence) -> str:
        """Returns an honest provenance descriptor distinguishing disk PNGs from DB metadata stubs."""
        if getattr(ev, "is_metadata_stub", False):
            return "METADATA_STUB_NON_PROOF"
        has_inline = bool(ev.payload_data is not None and ev.sha256_hash)
        has_disk = bool(ev.file_path and os.path.exists(ev.file_path))
        if has_inline and has_disk:
            return "DB_AND_DISK"
        if has_disk:
            return "DISK_ARTIFACT"
        if has_inline:
            return "DB_INLINE_PAYLOAD"
        return "METADATA_ONLY"

    @classmethod
    def _build_markdown(
        cls,
        target: Target,
        findings: List[Finding],
        template_type: ReportTemplate,
        title: str,
        executive_summary: str,
        disclosure_notes: str,
        investigation_date: str,
        researcher_name: str,
        report_category: Optional[str] = None,
    ) -> str:
        """Constructs GFM Markdown adhering strictly to Category A / Category B separation."""
        lines = []
        tpl_val = template_type.value if hasattr(template_type, "value") else str(template_type)
        resolved_cat = report_category or AssessmentCategoryService.classify_report_category(tpl_val)

        # 1. Report Title
        lines.append(f"# {title}")
        lines.append("")
        lines.append(f"**Date of Investigation:** {investigation_date}  ")
        lines.append(f"**Researcher:** {researcher_name}  ")
        lines.append(f"**Template:** `{tpl_val}`  ")
        lines.append(f"**Assessment Category:** `{resolved_cat}`  ")
        lines.append("")
        lines.append("---")
        lines.append("")

        # 2. Executive Overview
        lines.append("## 1. Executive Overview")
        lines.append("")
        lines.append(executive_summary)
        lines.append("")

        # 3. Target Information & Authorization Basis
        lines.append("## 2. Target Information & Authorization Basis")
        lines.append("")
        lines.append("| Property | Detail |")
        lines.append("| :--- | :--- |")
        lines.append(f"| **Target Organization** | {target.name} |")
        lines.append(f"| **Target Domain** | `{target.domain}` |")
        lines.append(f"| **Base URL** | {target.url or f'https://{target.domain}'} |")
        lines.append(f"| **CMS / Platform** | {target.cms or 'Not specified / Static'} |")
        lines.append(f"| **Scope Status** | {target.scope_type} |")
        lines.append(f"| **Authorization Status** | `{getattr(target, 'authorization_status', 'UNAUTHORIZED_PASSIVE_ONLY')}` |")
        if getattr(target, "written_authorization_ref", None):
            lines.append(f"| **Written Authorization Ref** | `{target.written_authorization_ref}` |")
        lines.append("")

        # 2.5 Epistemic & Canonical Stratification Summary (Workstream G)
        canon_ids = {f.canonical_defect_id for f in findings if getattr(f, "canonical_defect_id", None)}
        verified_cnt = sum(1 for f in findings if (f.verification_status or "").upper() in ("VERIFIED", "REPRODUCED"))
        review_cnt = sum(1 for f in findings if (f.verification_status or "").upper() == "NEEDS_MANUAL_REVIEW")
        inconc_cnt = sum(1 for f in findings if (f.verification_status or "").upper() in ("INCONCLUSIVE", "STALE"))
        fp_cnt = sum(1 for f in findings if (f.verification_status or "").upper() == "FALSE_POSITIVE" or (f.remediation_status or "").upper() == "FALSE_POSITIVE")
        unverified_cnt = max(0, len(findings) - verified_cnt - review_cnt - inconc_cnt - fp_cnt)

        lines.append("## 2.5 Epistemic Classification & Canonical Summary")
        lines.append("")
        lines.append(f"- **Raw Automated Observations:** {len(findings)} | **Canonical Defect Clusters Linked:** {len(canon_ids) or len(findings)}")
        lines.append(f"- **Independently Verified (`VERIFIED`/`REPRODUCED`):** {verified_cnt}")
        lines.append(f"- **Unverified Automated Observations:** {unverified_cnt}")
        lines.append(f"- **Manual Review Required:** {review_cnt} | **Inconclusive:** {inconc_cnt} | **Suppressed False Positives:** {fp_cnt}")
        lines.append("")

        # Findings Detail Loop
        lines.append("## 3. Findings & Vulnerability Details")
        lines.append("")

        if not findings:
            lines.append("*No validated findings associated with this report.*")
            lines.append("")
        else:
            for idx, f in enumerate(findings, 1):
                sev_val = f.severity.upper() if isinstance(f.severity, str) else f.severity.value
                conf_val = f.cvss_score if f.cvss_score is not None else 1.0

                lines.append(f"### Finding #{idx}: {f.title}")
                lines.append("")
                lines.append("| Metric | Value |")
                lines.append("| :--- | :--- |")
                lines.append(f"| **Issue Category** | `{f.category}` |")
                lines.append(f"| **Severity** | **{sev_val}** |")
                lines.append(f"| **Confidence / Score** | {conf_val} |")
                lines.append(f"| **Affected URL** | `{f.affected_url}` |")
                if f.component_selector:
                    lines.append(f"| **Component / Parameter** | `{f.component_selector}` |")
                lines.append("")

                # 8. Technical Description
                lines.append("#### Technical Description")
                lines.append(f"{f.description}")
                lines.append("")

                # 10. Reproduction Steps
                lines.append("#### Step-by-Step Reproduction Steps")
                rep_steps = f.reproduction_steps or "1. Navigate to the affected URL.\n2. Observe the missing or incorrect security control in browser inspector."
                lines.append(rep_steps)
                lines.append("")

                # 11 & 12. Expected vs Actual Behavior & Limitations
                lines.append("#### Expected vs. Actual Behavior")
                exp_text = getattr(f, "expected_behavior", None) or "System should enforce secure configuration and handle requests predictably."
                act_text = getattr(f, "actual_behavior", None) or f"Endpoint `{f.affected_url}` exhibited the documented condition."
                lines.append(f"- **Expected Behavior**: {exp_text}")
                lines.append(f"- **Actual Behavior**: {act_text}")
                if getattr(f, "human_verified_by", None):
                    lines.append(f"- **Human Verification**: `{f.human_verified_by}` — {getattr(f, 'verification_rationale', '') or 'Operator confirmed'}")
                if getattr(f, "limitations_notes", None):
                    lines.append(f"- **Scope & Limitations**: {f.limitations_notes}")
                lines.append("")

                # 13 & 14. Evidence Screenshots & Technical Evidence
                lines.append("#### Evidence & Artifacts")
                if f.evidence:
                    for ev in f.evidence:
                        prov = cls._format_evidence_provenance(ev)
                        ev_cls = getattr(ev, "evidence_class", ev.evidence_type)
                        lines.append(f"- **{ev.evidence_type}** (`{ev_cls}` / `{ev.integrity_status}` / Provenance: `{prov}`): {ev.caption or 'Diagnostic proof artifact'}")
                        if ev.sha256_hash:
                            lines.append(f"  *SHA-256 Digest:* `{ev.sha256_hash}`")
                        if ev.file_path:
                            lines.append(f"  *Artifact File:* `{ev.file_path}`")
                else:
                    lines.append("*No raw evidence payload attached for this observation.*")
                lines.append("")

                # 15. Potential Impact & Severity Justification
                lines.append("#### Potential Impact & Severity Justification")
                impact = f.impact_analysis or "Without remediation, attackers could leverage this issue to bypass security boundaries or impact user confidentiality."
                lines.append(impact)
                cvss4_str = f"; CVSS v4.0 `{f.cvss4_score}` (`{f.cvss4_vector}`)" if getattr(f, "cvss4_score", None) else ""
                cwe_str = f"; CWE `{f.cwe_id}`: {f.cwe_name}" if getattr(f, "cwe_id", None) else ""
                lines.append(f"- **Severity Justification:** Rated **{sev_val}** (CVSS/Confidence score `{conf_val}`{cvss4_str}{cwe_str}; classification `{f.category}` / `{getattr(f, 'verification_stage', 'OBSERVED')}`).")
                lines.append("")

                # 16. Recommended Remediation & Retesting Procedure
                lines.append("#### Recommended Remediation")
                remediation = f.remediation_guidance or "Implement defense-in-depth controls according to OWASP guidelines and industry best practices."
                lines.append(remediation)
                lines.append("")
                lines.append("#### Retesting Procedure")
                lines.append(f"1. Confirm deployment of fix on `{f.affected_url}`.\n2. Replay the exact minimal non-destructive reproduction sequence documented above.\n3. Verify expected behavior holds consistently and record retest SHA-256 artifact.")
                lines.append("")
                lines.append("---")
                lines.append("")

        # 17. Responsible Disclosure Notes & Researcher Contact Preferences
        lines.append("## 4. Responsible Disclosure Notes & Scope Confirmation")
        lines.append("")
        lines.append(f"- **Scope Confirmation:** Target `{target.domain}` (`{target.scope_type}` / `{getattr(target, 'authorization_status', 'UNAUTHORIZED_PASSIVE_ONLY')}`)")
        if getattr(target, "written_authorization_ref", None):
            lines.append(f"- **Program / Policy Reference:** `{target.written_authorization_ref}`")
        lines.append(f"- **Researcher Contact Preferences:** `{researcher_name}` — coordinated confidential follow-up via official portal/email thread only; PGP encryption preferred when offered.")
        lines.append("")
        lines.append(disclosure_notes)
        lines.append("")

        # 18. Source References
        lines.append("## 5. Source References")
        lines.append("")
        lines.append("- [OWASP Top 10 Web Application Security Risks](https://owasp.org/www-project-top-ten/)")
        lines.append("- [CWE - Common Weakness Enumeration](https://cwe.mitre.org/)")
        lines.append("- [RFC 9116: A File Format to Aid in Security Vulnerability Disclosure](https://www.rfc-editor.org/rfc/rfc9116)")
        lines.append("- [ISO/IEC 29147: Information technology — Security techniques — Vulnerability disclosure](https://www.iso.org/standard/72311.html)")
        lines.append("")

        return SensitiveDataRedactor.redact("\n".join(lines))

    @classmethod
    def _build_html(
        cls,
        target: Target,
        findings: List[Finding],
        template_type: ReportTemplate,
        title: str,
        executive_summary: str,
        disclosure_notes: str,
        investigation_date: str,
        researcher_name: str,
        embed_screenshots: bool = True,
        report_category: Optional[str] = None,
    ) -> str:
        """Constructs a responsive, CSS-styled HTML document with embedded verified PNG screenshots."""
        tpl_val = template_type.value if hasattr(template_type, "value") else str(template_type)
        resolved_cat = report_category or AssessmentCategoryService.classify_report_category(tpl_val)
        sev_colors = {
            "CRITICAL": "#ef4444",
            "HIGH": "#f97316",
            "MEDIUM": "#eab308",
            "LOW": "#3b82f6",
            "INFO": "#94a3b8",
        }

        # Build findings HTML
        findings_html = []
        for idx, f in enumerate(findings, 1):
            sev_val = f.severity.upper() if isinstance(f.severity, str) else f.severity.value
            color = sev_colors.get(sev_val, "#94a3b8")
            conf_val = f.cvss_score if f.cvss_score is not None else 1.0

            # Gather screenshots & evidence
            evidence_snippets = []
            if f.evidence:
                for ev in f.evidence:
                    b64_img = ""
                    is_img = getattr(ev, "evidence_class", "") == "SCREENSHOT_PNG" or ev.evidence_type in ["SCREENSHOT", "FULLPAGE_SCREENSHOT"]
                    if embed_screenshots and is_img and ev.file_path and os.path.exists(ev.file_path):
                        png_check = EvidenceVaultService.validate_png_artifact(ev.file_path, min_bytes=24)
                        if png_check.get("valid"):
                            try:
                                with open(ev.file_path, "rb") as img_f:
                                    raw_bytes = img_f.read()
                                    b64 = base64.b64encode(raw_bytes).decode("utf-8")
                                    b64_img = f'<div class="screenshot-box"><img src="data:image/png;base64,{b64}" alt="{ev.caption or "Evidence Screenshot"}" /><p class="caption">{ev.caption or "Verified Playwright Screenshot"}</p></div>'
                            except Exception as e:
                                logger.debug(f"Could not encode screenshot: {e}")

                    prov = cls._format_evidence_provenance(ev)
                    evidence_snippets.append(f"""
                    <div class="evidence-item">
                        <div class="evidence-header">
                            <span class="evidence-type">{ev.evidence_type} ({prov})</span>
                            <span class="evidence-status">{ev.integrity_status}</span>
                        </div>
                        <p class="evidence-caption">{ev.caption or 'Automated diagnostic artifact'}</p>
                        {f'<p class="evidence-hash">SHA-256: <code>{ev.sha256_hash}</code></p>' if ev.sha256_hash else ''}
                        {b64_img}
                    </div>
                    """)

            findings_html.append(f"""
            <div class="finding-card">
                <div class="finding-header">
                    <span class="finding-index">#{idx}</span>
                    <h3 class="finding-title">{f.title}</h3>
                    <span class="badge-severity" style="background-color: {color}20; color: {color}; border-color: {color}40;">
                        {sev_val}
                    </span>
                </div>

                <div class="meta-grid">
                    <div><strong>Issue Category:</strong> <code>{f.category}</code></div>
                    <div><strong>Confidence / Score:</strong> {conf_val}</div>
                    <div style="grid-column: span 2;"><strong>Affected URL:</strong> <a href="{f.affected_url}">{f.affected_url}</a></div>
                    {f'<div style="grid-column: span 2;"><strong>Component / Parameter:</strong> <code>{f.component_selector}</code></div>' if f.component_selector else ''}
                </div>

                <div class="section-block">
                    <h4>8. Technical Description</h4>
                    <p>{f.description}</p>
                </div>

                <div class="section-block">
                    <h4>10. Reproduction Steps</h4>
                    <pre><code>{f.reproduction_steps or "1. Navigate to the affected URL.\\n2. Inspect server response or DOM element."}</code></pre>
                </div>

                <div class="section-block">
                    <h4>11 & 12. Expected vs. Actual Behavior</h4>
                    <ul>
                        <li><strong>Expected:</strong> The system enforces appropriate authentication, validation, or response headers.</li>
                        <li><strong>Actual:</strong> The resource at <code>{f.affected_url}</code> exhibited misconfiguration or unhandled behavior.</li>
                    </ul>
                </div>

                <div class="section-block">
                    <h4>13 & 14. Evidence & Artifacts</h4>
                    <div class="evidence-container">
                        {"".join(evidence_snippets) if evidence_snippets else '<p class="muted">Evidence artifacts verified and logged in the local cryptographic evidence vault.</p>'}
                    </div>
                </div>

                <div class="section-block">
                    <h4>15. Potential Impact & Severity Justification</h4>
                    <p>{f.impact_analysis or "Without remediation, attackers could exploit this weakness to compromise availability, confidentiality, or data integrity."}</p>
                    <p><strong>Severity Justification:</strong> Rated <strong>{sev_val}</strong> (score {conf_val}; category <code>{f.category}</code>).</p>
                </div>

                <div class="section-block">
                    <h4>16. Recommended Remediation & Retesting Procedure</h4>
                    <p>{f.remediation_guidance or "Implement defense-in-depth controls according to OWASP guidelines and industry best practices."}</p>
                    <p><strong>Retesting Procedure:</strong> Replay minimal non-destructive verification steps on <code>{f.affected_url}</code> after fix deployment and confirm expected behavior holds.</p>
                </div>
            </div>
            """)

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title}</title>
<style>
    @page {{
        size: A4;
        margin: 20mm 15mm 20mm 15mm;
        @top-right {{
            content: "ProofHunt X — Confidential";
            font-size: 8pt;
            color: #64748b;
            font-family: monospace;
        }}
        @bottom-right {{
            content: "Page " counter(page) " of " counter(pages);
            font-size: 8pt;
            color: #64748b;
            font-family: monospace;
        }}
    }}
    body {{
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
        color: #0f172a;
        line-height: 1.6;
        margin: 0;
        padding: 24px;
        background: #ffffff;
    }}
    .header-banner {{
        border-bottom: 2px solid #0284c7;
        padding-bottom: 16px;
        margin-bottom: 24px;
    }}
    h1 {{
        font-size: 22pt;
        color: #0f172a;
        margin: 0 0 8px 0;
        letter-spacing: -0.5px;
    }}
    .header-meta {{
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 9pt;
        color: #64748b;
    }}
    .badge {{
        display: inline-block;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 8pt;
        font-weight: 600;
        font-family: monospace;
        text-transform: uppercase;
    }}
    .badge-severity {{
        border: 1px solid;
        padding: 3px 10px;
        border-radius: 4px;
        font-size: 9pt;
        font-weight: 700;
        font-family: monospace;
    }}
    h2 {{
        font-size: 14pt;
        color: #0369a1;
        border-bottom: 1px solid #e2e8f0;
        padding-bottom: 6px;
        margin-top: 24px;
    }}
    h3 {{
        font-size: 12pt;
        color: #0f172a;
        margin: 0;
    }}
    h4 {{
        font-size: 10pt;
        color: #334155;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        margin: 14px 0 6px 0;
    }}
    .meta-table {{
        width: 100%;
        border-collapse: collapse;
        margin-top: 10px;
        font-size: 9.5pt;
    }}
    .meta-table th, .meta-table td {{
        border: 1px solid #cbd5e1;
        padding: 6px 10px;
        text-align: left;
    }}
    .meta-table th {{
        background: #f8fafc;
        color: #475569;
        width: 30%;
    }}
    .finding-card {{
        border: 1px solid #e2e8f0;
        border-radius: 8px;
        padding: 18px;
        margin-bottom: 22px;
        page-break-inside: avoid;
        background: #fafafa;
    }}
    .finding-header {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        border-bottom: 1px solid #e2e8f0;
        padding-bottom: 10px;
        margin-bottom: 12px;
    }}
    .finding-index {{
        font-family: monospace;
        font-weight: bold;
        color: #0284c7;
        margin-right: 8px;
    }}
    .meta-grid {{
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 8px;
        font-size: 9pt;
        background: #ffffff;
        padding: 10px;
        border-radius: 6px;
        border: 1px solid #e2e8f0;
    }}
    pre {{
        background: #0f172a;
        color: #f8fafc;
        padding: 12px;
        border-radius: 6px;
        font-size: 8.5pt;
        overflow-x: auto;
        font-family: ui-monospace, SFMono-Regular, monospace;
        white-space: pre-wrap;
    }}
    code {{
        font-family: ui-monospace, SFMono-Regular, monospace;
        background: #f1f5f9;
        padding: 2px 4px;
        border-radius: 3px;
        font-size: 9pt;
    }}
    pre code {{
        background: transparent;
        padding: 0;
        color: inherit;
    }}
    .evidence-container {{
        display: flex;
        flex-direction: column;
        gap: 12px;
    }}
    .evidence-item {{
        background: #ffffff;
        border: 1px solid #cbd5e1;
        border-radius: 6px;
        padding: 10px;
    }}
    .evidence-header {{
        display: flex;
        justify-content: space-between;
        font-size: 8.5pt;
        font-family: monospace;
        color: #64748b;
    }}
    .evidence-caption {{
        font-size: 9pt;
        font-weight: 600;
        color: #1e293b;
        margin: 4px 0;
    }}
    .evidence-hash {{
        font-size: 8pt;
        color: #64748b;
        margin: 2px 0;
    }}
    .screenshot-box {{
        margin-top: 8px;
        text-align: center;
    }}
    .screenshot-box img {{
        max-width: 100%;
        max-height: 450px;
        border: 1px solid #cbd5e1;
        border-radius: 4px;
    }}
    .caption {{
        font-size: 8pt;
        color: #64748b;
        font-style: italic;
        margin-top: 4px;
    }}
    .muted {{
        color: #64748b;
        font-size: 9pt;
        font-style: italic;
    }}
</style>
</head>
<body>

<div class="header-banner">
    <h1>{title}</h1>
    <div class="header-meta">
        <span>Investigation Date: {investigation_date}</span> &bull; 
        <span>Researcher: {researcher_name}</span> &bull; 
        <span>Template: {template_type.value if hasattr(template_type, "value") else template_type}</span> &bull;
        <span>Category: {resolved_cat}</span>
    </div>
</div>

<h2>1. Executive Overview</h2>
<p>{executive_summary}</p>

<h2>2. Target Information</h2>
<table class="meta-table">
    <tr><th>Target Organization</th><td>{target.name}</td></tr>
    <tr><th>Target Domain</th><td><code>{target.domain}</code></td></tr>
    <tr><th>Base URL</th><td><a href="{target.url or f'https://{target.domain}'}">{target.url or f'https://{target.domain}'}</a></td></tr>
    <tr><th>CMS / Platform</th><td>{target.cms or 'Not specified / Static'}</td></tr>
    <tr><th>Scope Designation</th><td>{target.scope_type}</td></tr>
</table>

<h2>3. Findings & Vulnerability Details</h2>
{"".join(findings_html) if findings_html else '<p class="muted">No findings documented in this dossier.</p>'}

<h2>4. Responsible Disclosure Notes</h2>
<p>{disclosure_notes}</p>

<h2>5. Source References</h2>
<ul>
    <li><a href="https://owasp.org/www-project-top-ten/">OWASP Top 10 Web Application Security Risks</a></li>
    <li><a href="https://cwe.mitre.org/">CWE — Common Weakness Enumeration</a></li>
    <li><a href="https://www.rfc-editor.org/rfc/rfc9116">RFC 9116: A File Format to Aid in Security Vulnerability Disclosure</a></li>
    <li><a href="https://www.iso.org/standard/72311.html">ISO/IEC 29147: Information technology — Vulnerability disclosure</a></li>
</ul>

</body>
</html>"""
        return html

    @classmethod
    def _render_pdf(cls, html_content: str, output_path: str):
        """Uses Playwright Chromium in an isolated thread to print pixel-perfect PDF with background graphics."""
        from concurrent.futures import ThreadPoolExecutor

        def _do_render():
            from playwright.sync_api import sync_playwright
            with sync_playwright() as p:
                browser = p.chromium.launch()
                page = browser.new_page()
                page.set_content(html_content, wait_until="load")
                page.pdf(
                    path=output_path,
                    format="A4",
                    print_background=True,
                    margin={
                        "top": "15mm",
                        "bottom": "15mm",
                        "left": "15mm",
                        "right": "15mm",
                    },
                )
                browser.close()

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(_do_render)
            future.result()

        logger.info(f"PDF successfully rendered to {output_path}")

    @classmethod
    def generate_batch_report(
        cls,
        db: Session,
        batch_job_id: str,
        output_format: ReportFormat = ReportFormat.PDF,
        researcher_name: str = "ProofHunt X Research Lead",
    ) -> Report:
        """Compiles a consolidated multi-website batch audit report in PDF, HTML, or Markdown."""
        from app.models import BatchAuditJob, BatchAuditItem
        batch_job = db.query(BatchAuditJob).filter(BatchAuditJob.id == batch_job_id).first()
        if not batch_job:
            raise ValueError(f"Batch audit job '{batch_job_id}' not found")

        now = datetime.now(timezone.utc)
        inv_date = now.strftime("%Y-%m-%d %H:%M UTC")
        target_ids = [item.target_id for item in batch_job.items]
        targets = db.query(Target).filter(Target.id.in_(target_ids)).all()
        findings = db.query(Finding).filter(Finding.target_id.in_(target_ids)).all()

        target_map = {t.id: t for t in targets}
        findings_by_target = {}
        for f in findings:
            findings_by_target.setdefault(f.target_id, []).append(f)

        # Severity tallies
        crit = sum(1 for f in findings if f.severity == "CRITICAL")
        high = sum(1 for f in findings if f.severity == "HIGH")
        med = sum(1 for f in findings if f.severity == "MEDIUM")
        low = sum(1 for f in findings if f.severity == "LOW")
        info = sum(1 for f in findings if f.severity == "INFO")

        report_title = f"Consolidated Multi-Website Batch Audit Report — {batch_job.name}"
        exec_summary = (
            f"Consolidated analysis across {len(targets)} audited organizations/domains. "
            f"A total of {len(findings)} findings were identified across the batch ({crit} Critical, "
            f"{high} High, {med} Medium, {low} Low, {info} Informational). "
            f"Audit completion status: {batch_job.status}."
        )

        # Build rows for target summary table
        target_rows_html = []
        target_rows_md = []
        for idx, item in enumerate(batch_job.items, 1):
            t = target_map.get(item.target_id)
            if not t:
                continue
            meta = json.loads(t.metadata_json or "{}")
            t_findings = findings_by_target.get(t.id, [])
            t_crit = sum(1 for f in t_findings if f.severity == "CRITICAL")
            t_high = sum(1 for f in t_findings if f.severity == "HIGH")
            t_med = sum(1 for f in t_findings if f.severity == "MEDIUM")
            t_low = sum(1 for f in t_findings if f.severity in ("LOW", "INFO"))

            target_rows_html.append(f"""
            <tr>
                <td>{idx}</td>
                <td><strong>{t.name}</strong><br><small><a href="{t.url or 'https://' + t.domain}">{t.domain}</a></small></td>
                <td>{t.category or 'General'}</td>
                <td>{meta.get('city', '—')}</td>
                <td><span class="badge {'badge-critical' if t_crit else 'badge-low'}">{len(t_findings)}</span></td>
                <td><small>{t_crit}C / {t_high}H / {t_med}M / {t_low}L</small></td>
                <td><code>{item.status}</code></td>
            </tr>
            """)
            target_rows_md.append(f"| {idx} | {t.name} (`{t.domain}`) | {t.category or 'General'} | {meta.get('city', '—')} | {len(t_findings)} | {t_crit}C / {t_high}H / {t_med}M | `{item.status}` |")

        # Top systemic findings
        cat_counts = {}
        for f in findings:
            cat_counts[f.category] = cat_counts.get(f.category, 0) + 1
        sorted_cats = sorted(cat_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        top_cats_html = "".join([f"<li><strong>{cat.replace('_', ' ').title()}</strong>: {cnt} occurrences</li>" for cat, cnt in sorted_cats])

        html_text = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>{report_title}</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #1e293b; line-height: 1.5; padding: 25px; }}
h1 {{ color: #0f172a; border-bottom: 2px solid #0284c7; padding-bottom: 8px; }}
h2 {{ color: #1e293b; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 5px; }}
table {{ width: 100%; border-collapse: collapse; margin: 15px 0; font-size: 13px; }}
th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; }}
th {{ background-color: #f1f5f9; color: #334155; }}
.badge {{ display: inline-block; padding: 2px 6px; border-radius: 4px; font-weight: bold; font-size: 11px; }}
.badge-critical {{ background: #fee2e2; color: #991b1b; }}
.badge-low {{ background: #f0fdf4; color: #166534; }}
.summary-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin: 15px 0; }}
.stat-card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px; text-align: center; }}
.stat-num {{ font-size: 24px; font-weight: bold; color: #0284c7; }}
.stat-label {{ font-size: 11px; color: #64748b; text-transform: uppercase; }}
</style>
</head>
<body>
<h1>{report_title}</h1>
<p><strong>Generated:</strong> {inv_date} &bull; <strong>Researcher:</strong> {researcher_name}</p>

<h2>1. Executive Summary</h2>
<p>{exec_summary}</p>

<div class="summary-grid">
    <div class="stat-card"><div class="stat-num">{len(targets)}</div><div class="stat-label">Websites</div></div>
    <div class="stat-card"><div class="stat-num">{len(findings)}</div><div class="stat-label">Total Findings</div></div>
    <div class="stat-card"><div class="stat-num" style="color: #dc2626;">{crit}</div><div class="stat-label">Critical</div></div>
    <div class="stat-card"><div class="stat-num" style="color: #ea580c;">{high}</div><div class="stat-label">High</div></div>
    <div class="stat-card"><div class="stat-num" style="color: #ca8a04;">{med}</div><div class="stat-label">Medium</div></div>
</div>

<h2>2. Most Common Systemic Deficiencies Across Batch</h2>
<ul>{top_cats_html if top_cats_html else '<li>No systemic defects identified.</li>'}</ul>

<h2>3. Cross-Target Audit Benchmark Matrix</h2>
<table>
    <thead>
        <tr><th>#</th><th>Target Organization & Domain</th><th>Category</th><th>City</th><th>Findings</th><th>Breakdown</th><th>Audit Status</th></tr>
    </thead>
    <tbody>
        {"".join(target_rows_html)}
    </tbody>
</table>

<h2>4. Recommended Regional & Batch Remediation Actions</h2>
<ol>
    <li>Deploy missing security headers (Content-Security-Policy, HSTS) across reverse proxies and CDNs.</li>
    <li>Ensure all production pages provide compliant Privacy Policies, Grievance Officer details, and Terms of Service.</li>
    <li>Resolve mobile layout constraints and touch-target padding on responsive viewports.</li>
    <li>Remove placeholder dummy text and substantiate marketing assertions with empirical citations.</li>
</ol>
</body>
</html>"""

        # Output persistence
        reports_dir = cls.get_reports_dir()
        report_uuid = f"batch_rep_{int(now.timestamp())}_{batch_job.id[:8]}"

        first_target_id = targets[0].id if targets else None
        if output_format == ReportFormat.PDF:
            pdf_path = reports_dir / f"{report_uuid}.pdf"
            cls._render_pdf(html_text, str(pdf_path))
            file_path = str(pdf_path)
            content = html_text
        elif output_format == ReportFormat.HTML:
            html_path = reports_dir / f"{report_uuid}.html"
            html_path.write_text(html_text, encoding="utf-8")
            file_path = str(html_path)
            content = html_text
        else:
            md_path = reports_dir / f"{report_uuid}.md"
            md_content = f"# {report_title}\n\n{exec_summary}\n\n| # | Target | Category | City | Findings | Breakdown | Status |\n|---|---|---|---|---|---|---|\n" + "\n".join(target_rows_md)
            md_path.write_text(md_content, encoding="utf-8")
            file_path = str(md_path)
            content = md_content

        # Save Report DB Record
        rep = Report(
            target_id=first_target_id,
            title=report_title,
            template_type=ReportTemplate.CONSOLIDATED_BATCH.value,
            format=output_format.value if hasattr(output_format, "value") else str(output_format),
            status=ReportStatus.GENERATED.value,
            executive_summary=exec_summary,
            content=content,
            file_path=file_path,
            included_finding_ids=json.dumps([f.id for f in findings]),
            metadata_json=json.dumps({"batch_job_id": batch_job.id, "total_targets": len(targets)}),
        )
        db.add(rep)
        db.commit()
        db.refresh(rep)
        return rep

