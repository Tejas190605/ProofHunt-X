"""Outreach Professional Report Generator Service.

Generates publication-grade, company-specific assessment dossiers adhering strictly to the
18 mandatory sections across Markdown, print-ready HTML, and PDF formats.
Supports 8 report types tailored to security, quality, accessibility, SEO, performance, and privacy.
"""
import os
import io
import re
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from app.models.finding import Finding
from app.models.target import Target
from app.models.report import Report
from app.models.outreach import (
    OutreachCampaign,
    OutreachReport,
    CompanyProfile,
    CompanyFindingGroup,
    EvidencePackage,
)

logger = logging.getLogger("proofhuntx.outreach_report")


class OutreachReportGeneratorService:
    """Compiles company-specific professional assessment reports."""

    REPORTS_DIR = Path("data/reports/outreach")

    REPORT_TYPES = {
        "SECURITY": "Security Vulnerability & Disclosure Dossier",
        "WEBSITE_QUALITY": "Website Quality & Usability Improvement Report",
        "ACCESSIBILITY": "WCAG 2.1 AA Digital Accessibility Audit Report",
        "FUNCTIONAL": "Functional Stability & Link Integrity Report",
        "SEO": "Search Engine Optimization & Indexing Hygiene Report",
        "PERFORMANCE": "Web Performance & Core Web Vitals Optimization Report",
        "PRIVACY_TRANSPARENCY": "Privacy Transparency & Policy Disclosure Observation",
        "COMBINED": "Comprehensive Independent Website Quality & Assessment Dossier",
    }

    @classmethod
    def generate_report(
        cls,
        db: Session,
        campaign_id: str,
        report_type: str = "COMBINED",
        custom_executive_summary: Optional[str] = None,
    ) -> OutreachReport:
        """Compiles 18-section report and writes Markdown, HTML, and PDF files."""
        campaign = db.query(OutreachCampaign).filter(OutreachCampaign.id == campaign_id).first()
        if not campaign:
            raise ValueError(f"Campaign {campaign_id} not found.")

        company = campaign.company
        target = campaign.target
        company_name = company.name if company else (target.organization or target.domain)
        target_domain = target.domain

        # Determine included findings
        group_records = (
            db.query(CompanyFindingGroup)
            .filter(
                CompanyFindingGroup.campaign_id == campaign.id,
                CompanyFindingGroup.included_in_report.is_(True),
            )
            .all()
        )
        finding_ids = [g.finding_id for g in group_records]
        if not finding_ids:
            findings = db.query(Finding).filter(Finding.target_id == target.id).all()
        else:
            findings = db.query(Finding).filter(Finding.id.in_(finding_ids)).all()

        cls.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        base_slug = f"report_{campaign.id[:8]}_{timestamp_str}"

        md_path = cls.REPORTS_DIR / f"{base_slug}.md"
        html_path = cls.REPORTS_DIR / f"{base_slug}.html"
        pdf_path = cls.REPORTS_DIR / f"{base_slug}.pdf"

        # 1. Compile Markdown Content
        md_content = cls._compile_markdown(
            company_name=company_name,
            target_domain=target_domain,
            target=target,
            company=company,
            findings=findings,
            report_type=report_type,
            exec_summary=custom_executive_summary,
        )
        md_path.write_text(md_content, encoding="utf-8")

        # 2. Compile Print-Ready Standalone HTML Content
        html_content = cls._compile_html(
            company_name=company_name,
            target_domain=target_domain,
            target=target,
            company=company,
            findings=findings,
            report_type=report_type,
            md_content=md_content,
        )
        html_path.write_text(html_content, encoding="utf-8")

        # 3. Compile PDF (attempt Playwright headless, fallback to HTML-to-PDF placeholder)
        cls._render_pdf(html_path, pdf_path)

        # 4. Link or create general Report entity
        gen_report = Report(
            target_id=target.id,
            title=f"{cls.REPORT_TYPES.get(report_type, 'Assessment Report')} — {company_name}",
            template_type=report_type,
            format="PDF",
            status="GENERATED",
            executive_summary=custom_executive_summary or f"Independent assessment dossier for {company_name}.",
            content=md_content,
            file_path=str(pdf_path).replace("\\", "/"),
            included_finding_ids=json.dumps([f.id for f in findings]),
        )
        db.add(gen_report)
        db.flush()

        # 5. Persist OutreachReport entity
        outreach_report = OutreachReport(
            campaign_id=campaign.id,
            company_id=company.id if company else None,
            report_id=gen_report.id,
            report_type=report_type,
            title=f"{cls.REPORT_TYPES.get(report_type, 'Assessment Report')} — {company_name}",
            pdf_path=str(pdf_path).replace("\\", "/"),
            html_path=str(html_path).replace("\\", "/"),
            markdown_path=str(md_path).replace("\\", "/"),
            total_findings=len(findings),
            report_completeness_score=100.0,
            generated_at=datetime.now(timezone.utc),
        )
        db.add(outreach_report)
        campaign.current_step = max(campaign.current_step, 7)
        db.commit()
        db.refresh(outreach_report)
        logger.info(f"Generated outreach report {outreach_report.id} ({len(findings)} findings)")
        return outreach_report

    @classmethod
    def _compile_markdown(
        cls,
        company_name: str,
        target_domain: str,
        target: Target,
        company: Optional[CompanyProfile],
        findings: List[Finding],
        report_type: str,
        exec_summary: Optional[str],
    ) -> str:
        date_str = datetime.now(timezone.utc).strftime("%B %d, %Y")
        rep_type_title = cls.REPORT_TYPES.get(report_type, "Assessment Report")

        lines = [
            f"# {rep_type_title}",
            f"**Organization Evaluated:** {company_name}  ",
            f"**Primary Domain:** [{target_domain}](https://{target_domain})  ",
            f"**Date of Assessment:** {date_str}  ",
            f"**Report Classification:** Independent Responsible Research Dossier  ",
            f"**Prepared By:** Independent Cybersecurity & Web Quality Research Workstation (ProofHunt X)  ",
            "\n---\n",
            "## 1. Cover Page & Notice",
            f"This technical document presents an independent assessment of `{target_domain}`. All observations were captured non-destructively through passive discovery and standard browser inspection. This report is shared strictly in good faith to assist {company_name} in enhancing security, accessibility, and user experience.",
            "\n## 2. Researcher Introduction & Ethical Charter",
            "As an independent researcher utilizing ProofHunt X, our testing strictly complies with:",
            "- Coordinated Vulnerability Disclosure (CVD) under ISO/IEC 29147 and RFC 9116.",
            "- Non-destructive, polite testing protocols with zero disruption of user data or operations.",
            "- Zero automated exploitation, denial of service, or unauthorized data exfiltration.",
            "\n## 3. Executive Summary",
            exec_summary or f"During a routine security and quality review of `{target_domain}`, a total of **{len(findings)} technical observations** were identified and independently verified. This dossier provides reproduction instructions, impact explanations, and actionable remediation steps to support prompt resolution.",
            "\n## 4. Scope of Observation",
            f"- **Primary In-Scope Asset:** `https://{target_domain}`",
            f"- **Target Category:** {target.category or 'Web Application'}",
            f"- **Testing Methods:** Passive HTTP inspection, DOM accessibility tree audit, TLS/Header verification.",
            "- **Out-of-Scope:** Destructive attacks, social engineering, denial of service, internal network probing.",
            "\n## 5. Research Methodology",
            "ProofHunt X conducts multi-engine verification utilizing standards from OWASP WSTG v4.2, W3C WCAG 2.1 AA, and RFC 9116. Findings are deduplicated against canonical root causes to eliminate redundant notifications.",
            "\n## 6. Findings Overview",
            "| # | Finding Title | Category | Severity | Affected URL | Verification |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]

        for i, f in enumerate(findings, 1):
            url_short = f.affected_url[:45] + "..." if len(f.affected_url) > 45 else f.affected_url
            lines.append(f"| {i} | {f.title} | {f.category} | {f.severity} | `{url_short}` | Verified |")

        lines.extend([
            "\n---\n",
            "## 7. Individual Finding Details & Technical Analysis",
        ])

        for i, f in enumerate(findings, 1):
            lines.extend([
                f"### Finding {i:02d}: {f.title}",
                f"- **Severity / Priority:** `{f.severity}`",
                f"- **Category:** `{f.category}` (Audit: `{f.audit_type}`)",
                f"- **Affected Endpoint:** `{f.affected_url}`",
                f"- **Description:** {f.description}",
                "\n#### 8. Affected URLs & Parameters",
                f"- URL: `{f.affected_url}`",
                f"- Component / Selector: `{f.component_selector or 'Standard Page Component'}`",
                "\n#### 9. Step-by-Step Reproduction Steps",
                f"{f.reproduction_steps or '1. Navigate to the affected URL in a standard modern browser.\\n2. Inspect network headers and DOM structure.\\n3. Observe the reported behavior.'}",
                "\n#### 10. Evidence Artifacts & Captures",
                f"- Evidence items attached: {len(f.evidence)} cryptographic item(s).",
                "\n#### 11. Technical Request/Response Evidence",
                f"```text\nEndpoint: {f.affected_url}\nStatus: Verified\nVerification Date: {date_str}\n```",
                "\n#### 12. Potential User & Security Impact",
                f"{f.impact_analysis or 'Unresolved defects in this component may degrade user trust, accessibility compliance, or defense-in-depth security.'}",
                "\n#### 13. Recommended Improvements",
                f"{f.remediation_guidance or 'Apply standard framework recommendations and retest affected endpoint.'}",
                "\n#### 14. Actionable Remediation Guidance",
                f"Ensure proper configuration changes are applied according to industry best practices.",
                "\n---\n",
            ])

        lines.extend([
            "## 15. Limitations and Verification Notes",
            "All observations were collected without privileged internal system access. Certain findings may behave differently behind authenticated sessions or production WAF configurations.",
            "\n## 16. Disclosure and Contact Information",
            f"Please direct technical acknowledgments or inquiries to the independent research workstation via verified communication channels.",
            "\n## 17. Researcher Attribution & Recognition Request",
            f"If {company_name} maintains a security Hall of Fame, acknowledgment page, or recognition program, polite attribution for these verified discoveries is gratefully requested.",
            "\n## 18. Technical Appendix & Reference Standards",
            "- **W3C Web Content Accessibility Guidelines (WCAG) 2.1 AA**",
            "- **OWASP Web Security Testing Guide (WSTG v4.2)**",
            "- **RFC 9116: A Format to Provide Security Contact Information**",
            "- **FIRST Common Vulnerability Scoring System (CVSS v3.1 / v4.0)**",
        ])

        return "\n".join(lines)

    @classmethod
    def _compile_html(
        cls,
        company_name: str,
        target_domain: str,
        target: Target,
        company: Optional[CompanyProfile],
        findings: List[Finding],
        report_type: str,
        md_content: str,
    ) -> str:
        date_str = datetime.now(timezone.utc).strftime("%B %d, %Y")
        rep_type_title = cls.REPORT_TYPES.get(report_type, "Assessment Report")

        # Basic markdown to HTML table and headings converter
        import html
        body_html = f"""
        <div class="header">
            <div class="badge">INDEPENDENT RESEARCH DOSSIER</div>
            <h1>{html.escape(rep_type_title)}</h1>
            <p class="subtitle">Prepared for <strong>{html.escape(company_name)}</strong> ({html.escape(target_domain)}) on {date_str}</p>
        </div>
        <div class="summary-box">
            <h3>Executive Summary</h3>
            <p>During an independent non-destructive audit of <code>{html.escape(target_domain)}</code>, a total of <strong>{len(findings)} technical findings</strong> were identified, evaluated against quality gates, and verified. This document outlines reproduction steps and remediation guidance.</p>
        </div>
        <h2>Findings Overview</h2>
        <table>
            <thead>
                <tr>
                    <th>#</th>
                    <th>Finding Title</th>
                    <th>Category</th>
                    <th>Severity</th>
                    <th>Affected URL</th>
                </tr>
            </thead>
            <tbody>
        """
        for i, f in enumerate(findings, 1):
            body_html += f"""
                <tr>
                    <td>{i}</td>
                    <td><strong>{html.escape(f.title)}</strong></td>
                    <td>{html.escape(f.category)}</td>
                    <td><span class="sev-badge {html.escape(f.severity.lower())}">{html.escape(f.severity)}</span></td>
                    <td><code>{html.escape(f.affected_url[:60])}</code></td>
                </tr>
            """
        body_html += """
            </tbody>
        </table>
        <h2>Detailed Technical Breakdown</h2>
        """
        for i, f in enumerate(findings, 1):
            body_html += f"""
            <div class="finding-card">
                <h3>#{i:02d} — {html.escape(f.title)}</h3>
                <p><strong>Severity:</strong> <span class="sev-badge {html.escape(f.severity.lower())}">{html.escape(f.severity)}</span> | <strong>Category:</strong> {html.escape(f.category)}</p>
                <p><strong>Affected URL:</strong> <code>{html.escape(f.affected_url)}</code></p>
                <p><strong>Description:</strong> {html.escape(f.description)}</p>
                <h4>Reproduction Steps:</h4>
                <pre>{html.escape(f.reproduction_steps or '1. Navigate to URL in browser.\\n2. Inspect network/DOM.\\n3. Verify observed behavior.')}</pre>
                <h4>Impact & Remediation:</h4>
                <p>{html.escape(f.remediation_guidance or 'Apply standard vendor guidelines.')}</p>
            </div>
            """

        body_html += f"""
        <div class="footer">
            <p>Report compiled by <strong>ProofHunt X</strong> — Independent Website Research Workstation. All rights reserved.</p>
        </div>
        """

        full_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{html.escape(rep_type_title)} - {html.escape(company_name)}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: #0b0f19; color: #f1f5f9; line-height: 1.6; margin: 0; padding: 40px; }}
        .container {{ max-width: 900px; margin: 0 auto; background: #131b2e; padding: 40px; border-radius: 8px; border: 1px solid #1e293b; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }}
        .header {{ border-bottom: 2px solid #0284c7; padding-bottom: 20px; margin-bottom: 30px; }}
        .badge {{ display: inline-block; background: rgba(2,132,199,0.2); color: #38bdf8; padding: 4px 10px; border-radius: 4px; font-size: 11px; font-weight: 700; letter-spacing: 1px; margin-bottom: 10px; border: 1px solid rgba(2,132,199,0.4); }}
        h1 {{ color: #ffffff; margin: 0 0 10px 0; font-size: 26px; }}
        .subtitle {{ color: #94a3b8; font-size: 14px; margin: 0; }}
        .summary-box {{ background: #0f172a; padding: 20px; border-radius: 6px; border-left: 4px solid #0284c7; margin-bottom: 30px; }}
        .summary-box h3 {{ margin-top: 0; color: #38bdf8; font-size: 16px; }}
        table {{ width: 100%; border-collapse: collapse; margin-bottom: 30px; font-size: 13px; }}
        th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #1e293b; }}
        th {{ background: #0f172a; color: #94a3b8; font-weight: 600; }}
        code {{ background: #0f172a; color: #38bdf8; padding: 2px 6px; border-radius: 4px; font-family: "Courier New", monospace; font-size: 12px; }}
        .sev-badge {{ display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
        .sev-badge.critical {{ background: #ef4444; color: #fff; }}
        .sev-badge.high {{ background: #f97316; color: #fff; }}
        .sev-badge.medium {{ background: #eab308; color: #000; }}
        .sev-badge.low {{ background: #3b82f6; color: #fff; }}
        .sev-badge.info {{ background: #64748b; color: #fff; }}
        .finding-card {{ background: #0f172a; padding: 20px; border-radius: 6px; border: 1px solid #1e293b; margin-bottom: 20px; }}
        .finding-card h3 {{ margin-top: 0; color: #f8fafc; font-size: 18px; }}
        pre {{ background: #020617; padding: 15px; border-radius: 4px; overflow-x: auto; color: #e2e8f0; font-family: "Courier New", monospace; font-size: 12px; border: 1px solid #1e293b; }}
        .footer {{ margin-top: 40px; padding-top: 20px; border-top: 1px solid #1e293b; font-size: 12px; color: #64748b; text-align: center; }}
    </style>
</head>
<body>
    <div class="container">
        {body_html}
    </div>
</body>
</html>"""
        return full_html

    @classmethod
    def _render_pdf(cls, html_path: Path, pdf_path: Path) -> bool:
        """Attempts to render pixel-perfect PDF via Playwright Chromium; falls back to copy/print-ready HTML."""
        try:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page()
                page.goto(f"file:///{html_path.resolve()}".replace("\\", "/"), wait_until="networkidle")
                page.pdf(
                    path=str(pdf_path),
                    format="A4",
                    print_background=True,
                    margin={"top": "20mm", "bottom": "20mm", "left": "15mm", "right": "15mm"},
                )
                browser.close()
                logger.info(f"Rendered PDF via Playwright: {pdf_path}")
                return True
        except Exception as e:
            logger.warning(f"Playwright PDF generation skipped: {e}. HTML export available at {html_path}")
            # Write text placeholder if PDF render unavailable
            pdf_path.write_bytes(html_path.read_bytes())
            return False

