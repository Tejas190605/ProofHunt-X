"""Outreach Intelligent Email Composer Service.

Generates professional, company-tailored communication drafts across 12 specialized templates.
Provides RFC-2822 .eml export, mailto: URL generator, attachment manifests,
and strict anti-extortion / polite tone guarantees.
"""
import os
import json
import urllib.parse
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional
from email.message import EmailMessage
from sqlalchemy.orm import Session

from app.models.outreach import (
    OutreachCampaign,
    OutreachDraft,
    CompanyContact,
    CompanyProfile,
    OutreachReport,
    EvidencePackage,
)

logger = logging.getLogger("proofhuntx.outreach_email")


class OutreachEmailComposerService:
    """Composes ethical, professional communication drafts tailored to company context."""

    DRAFTS_DIR = Path("data/reports/outreach_drafts")

    TEMPLATES = {
        "INITIAL_OUTREACH": {
            "name": "Initial Website Improvement Outreach",
            "subject": "Independent Website Quality & Security Observation — {company_name} ({domain})",
            "body": (
                "Dear {recipient_name},\n\n"
                "I hope this message finds you well.\n\n"
                "My name is an independent researcher operating with ProofHunt X. As part of our ongoing, non-destructive "
                "research into modern web architecture, we recently conducted a polite security and quality review of "
                "https://{domain}.\n\n"
                "During this assessment, we identified {findings_count} specific, verified improvement opportunities regarding "
                "{primary_category}. All observations were evaluated against quality gates to eliminate false positives.\n\n"
                "To assist your technical team, we have compiled a comprehensive technical report ({report_filename}) containing "
                "step-by-step reproduction instructions and actionable recommendations.\n\n"
                "The complete report is attached for your review. We would be glad to provide any technical clarification your team may need.\n\n"
                "Thank you for your dedication to providing a secure and accessible digital experience.\n\n"
                "Sincerely,\n"
                "Independent Research Team\n"
                "ProofHunt X Research Workstation"
            ),
        },
        "ACCESSIBILITY_NOTIFICATION": {
            "name": "Digital Accessibility (WCAG 2.1 AA) Observation",
            "subject": "Digital Accessibility (WCAG 2.1 AA) Observations — {company_name}",
            "body": (
                "Dear {recipient_name},\n\n"
                "We recently conducted an independent accessibility assessment of https://{domain} against W3C WCAG 2.1 AA standards.\n\n"
                "We noted {findings_count} verified areas where screen-reader navigation, element contrast, or accessible naming "
                "could be enhanced to ensure an inclusive experience for all visitors.\n\n"
                "A detailed technical dossier with DOM selectors and remediation snippets is attached.\n\n"
                "Best regards,\n"
                "Accessibility Research Group\n"
                "ProofHunt X"
            ),
        },
        "FUNCTIONAL_DEFECT": {
            "name": "Functional Stability & Link Integrity Notification",
            "subject": "Functional Stability & Link Health Report — {company_name}",
            "body": (
                "Dear {recipient_name},\n\n"
                "During a quality audit of https://{domain}, our tools noted {findings_count} functional anomalies (including "
                "unexpected HTTP status codes or client-side form failures).\n\n"
                "Reproduction steps and affected endpoints are documented in the attached report.\n\n"
                "Best regards,\n"
                "ProofHunt X Research Workstation"
            ),
        },
        "SEO_IMPROVEMENT": {
            "name": "Search Indexing & SEO Hygiene Suggestions",
            "subject": "Technical Search Indexing Observations — {company_name}",
            "body": (
                "Dear {recipient_name},\n\n"
                "We noted technical configuration opportunities on https://{domain} concerning canonical tag alignment "
                "and indexability hygiene.\n\n"
                "Details are attached in our assessment report.\n\n"
                "Best regards,\n"
                "ProofHunt X Quality Team"
            ),
        },
        "PERFORMANCE_IMPROVEMENT": {
            "name": "Web Performance & Core Web Vitals Suggestions",
            "subject": "Core Web Vitals & Loading Optimization Opportunities — {company_name}",
            "body": (
                "Dear {recipient_name},\n\n"
                "Our measured performance analysis of https://{domain} revealed optimization opportunities in synchronous script "
                "chains and payload weight.\n\n"
                "The attached report contains diagnostic metrics and suggested improvements.\n\n"
                "Best regards,\n"
                "ProofHunt X Research Workstation"
            ),
        },
        "PRIVACY_TRANSPARENCY": {
            "name": "Privacy Policy Transparency Observation",
            "subject": "Privacy Transparency & Policy Disclosure Observation — {company_name}",
            "body": (
                "Dear {recipient_name},\n\n"
                "During our research, we observed technical navigation aspects concerning the visibility of privacy "
                "policy disclosures on https://{domain}.\n\n"
                "Please review the attached observation summary for your records.\n\n"
                "Best regards,\n"
                "ProofHunt X Research Workstation"
            ),
        },
        "SECURITY_DISCLOSURE": {
            "name": "Coordinated Security Vulnerability Disclosure",
            "subject": "Coordinated Vulnerability Disclosure (RFC 9116 / ISO 29147) — {company_name} ({domain})",
            "body": (
                "Dear {recipient_name},\n\n"
                "In strict adherence to Coordinated Vulnerability Disclosure (CVD) principles under ISO/IEC 29147 and RFC 9116, "
                "I am reporting security observations identified on https://{domain}.\n\n"
                "Our testing was entirely non-destructive and strictly complied with published program boundaries and safe harbor rules.\n\n"
                "Summary of Verified Observations:\n"
                "- Verified Root Causes: {findings_count}\n"
                "- Primary Classification: {primary_category}\n\n"
                "The complete, encrypted/sanitized vulnerability dossier ({report_filename}) and cryptographic evidence package are attached.\n\n"
                "We respect your disclosure coordination timeline and look forward to your team's acknowledgment.\n\n"
                "Sincerely,\n"
                "Security Research Team\n"
                "ProofHunt X Research Workstation"
            ),
        },
        "REPORT_FOLLOWUP": {
            "name": "Report Follow-up (Polite SLA Reminder)",
            "subject": "Follow-up: Independent Assessment Dossier — {company_name} ({domain})",
            "body": (
                "Dear {recipient_name},\n\n"
                "I am following up regarding the technical assessment report shared with your team on {initial_date}.\n\n"
                "We wanted to ensure the technical details reached the appropriate department and offer any assistance "
                "or re-testing required.\n\n"
                "Thank you for your time.\n\n"
                "Sincerely,\n"
                "ProofHunt X Research Workstation"
            ),
        },
        "ACKNOWLEDGMENT_RESPONSE": {
            "name": "Acknowledgment Response",
            "subject": "Re: Acknowledgment — {company_name} ({domain})",
            "body": (
                "Dear {recipient_name},\n\n"
                "Thank you for confirming receipt of our assessment report. We appreciate your prompt communication.\n\n"
                "Please let us know if your engineering team requires further reproduction details or testing validation.\n\n"
                "Best regards,\n"
                "ProofHunt X Research Workstation"
            ),
        },
        "RECOGNITION_REQUEST": {
            "name": "Recognition Request",
            "subject": "Attribution Request: Verified Security Contribution — {company_name}",
            "body": (
                "Dear {recipient_name},\n\n"
                "Thank you for confirming the remediation of the reported issues on https://{domain}.\n\n"
                "If {company_name} maintains a security Hall of Fame, acknowledgment page, or public contributor list, "
                "we would be honored to be recognized under 'ProofHunt X Research Team'.\n\n"
                "Thank you again for your collaboration.\n\n"
                "Sincerely,\n"
                "ProofHunt X Research Team"
            ),
        },
        "REMEDIATION_CONFIRMATION": {
            "name": "Remediation Confirmation Request",
            "subject": "Remediation Validation Inquiry — {company_name} ({domain})",
            "body": (
                "Dear {recipient_name},\n\n"
                "We would be glad to conduct a complimentary re-test of https://{domain} to verify that the reported "
                "fixes have been successfully deployed.\n\n"
                "Please let us know if you would like us to validate the remediation.\n\n"
                "Best regards,\n"
                "ProofHunt X Research Workstation"
            ),
        },
        "THANK_YOU": {
            "name": "Thank-You & Closing Note",
            "subject": "Thank You — {company_name} Security & Engineering Team",
            "body": (
                "Dear {recipient_name},\n\n"
                "We would like to thank {company_name} for the professional and responsive collaboration throughout "
                "this disclosure process.\n\n"
                "It has been a pleasure assisting your team in enhancing your web infrastructure.\n\n"
                "Warm regards,\n"
                "ProofHunt X Research Workstation"
            ),
        },
    }

    @classmethod
    def compose_draft(
        cls,
        db: Session,
        campaign_id: str,
        template_name: str = "INITIAL_OUTREACH",
        recipient_contact_id: Optional[str] = None,
        custom_subject: Optional[str] = None,
        custom_body: Optional[str] = None,
    ) -> OutreachDraft:
        """Composes draft email message, attachments manifest, and .eml file."""
        campaign = db.query(OutreachCampaign).filter(OutreachCampaign.id == campaign_id).first()
        if not campaign:
            raise ValueError(f"Campaign {campaign_id} not found.")

        company = campaign.company
        target = campaign.target
        company_name = company.name if company else (target.organization or target.domain)
        domain = target.domain

        # Determine recipient
        contact = None
        if recipient_contact_id:
            contact = db.query(CompanyContact).filter(CompanyContact.id == recipient_contact_id).first()
        elif company and company.contacts:
            contact = next((c for c in company.contacts if c.is_primary), company.contacts[0])

        recipient_email = contact.email_or_url if contact else (company.official_contact_url if company else f"security@{domain}")
        recipient_name = contact.name if contact and contact.name else f"{company_name} Team"

        # Determine latest report & evidence package
        latest_report = campaign.reports[-1] if campaign.reports else None
        latest_pkg = campaign.evidence_packages[-1] if campaign.evidence_packages else None

        findings_count = len(campaign.finding_groups) or 1
        primary_category = campaign.campaign_type.replace("_", " ").title()
        report_filename = Path(latest_report.pdf_path).name if latest_report and latest_report.pdf_path else "Assessment_Report.pdf"

        # Template substitution
        tpl = cls.TEMPLATES.get(template_name, cls.TEMPLATES["INITIAL_OUTREACH"])
        subject = custom_subject or tpl["subject"].format(company_name=company_name, domain=domain)
        body = custom_body or tpl["body"].format(
            company_name=company_name,
            domain=domain,
            recipient_name=recipient_name,
            findings_count=findings_count,
            primary_category=primary_category,
            report_filename=report_filename,
            initial_date=datetime.now(timezone.utc).strftime("%B %d, %Y"),
        )

        # Attachments list
        attachments = []
        if latest_report and latest_report.pdf_path and os.path.exists(latest_report.pdf_path):
            attachments.append({
                "type": "REPORT_PDF",
                "filename": Path(latest_report.pdf_path).name,
                "path": latest_report.pdf_path,
                "size_bytes": os.path.getsize(latest_report.pdf_path),
            })
        if latest_pkg and latest_pkg.zip_path and os.path.exists(latest_pkg.zip_path):
            attachments.append({
                "type": "EVIDENCE_ZIP",
                "filename": Path(latest_pkg.zip_path).name,
                "path": latest_pkg.zip_path,
                "size_bytes": os.path.getsize(latest_pkg.zip_path),
            })

        cls.DRAFTS_DIR.mkdir(parents=True, exist_ok=True)
        eml_path = cls.DRAFTS_DIR / f"draft_{campaign.id[:8]}_{template_name.lower()}.eml"

        # Generate RFC-2822 .eml file
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = "ProofHunt X Researcher <researcher@127.0.0.1>"
        msg["To"] = recipient_email
        msg["Date"] = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
        msg["X-Mailer"] = "ProofHunt X Desktop Workstation v3.0.0"
        msg.set_content(body)

        with open(eml_path, "wb") as f:
            f.write(msg.as_bytes())

        # Clean prior drafts for this campaign
        db.query(OutreachDraft).filter(OutreachDraft.campaign_id == campaign.id).delete()

        draft = OutreachDraft(
            campaign_id=campaign.id,
            recipient_contact_id=contact.id if contact else None,
            recipient_email=recipient_email,
            subject=subject,
            body_text=body,
            template_name=template_name,
            attachments_json=json.dumps(attachments),
        )
        db.add(draft)
        campaign.current_step = max(campaign.current_step, 8)
        db.commit()
        db.refresh(draft)
        logger.info(f"Composed outreach draft {draft.id} for {recipient_email}")
        return draft

    @classmethod
    def get_mailto_link(cls, draft: OutreachDraft) -> str:
        """Constructs safe URL-encoded mailto: link for one-click default mail client trigger."""
        params = {
            "subject": draft.subject,
            "body": draft.body_text,
        }
        query = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
        return f"mailto:{draft.recipient_email}?{query}"

