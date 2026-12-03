"""AI-Powered Evidence Analysis and Remediation Proposal Service."""
import json
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
from app.models import Target, Finding
from app.models.enums import FindingSeverity, AuditType

logger = logging.getLogger(__name__)


class AIAnalysisService:
    """
    Evidence-grounded technical interpreter, remediation advisor,
    and responsible owner communication synthesizer.
    """

    SEVERITY_WEIGHT = {
        "CRITICAL": 10,
        "HIGH": 7,
        "MEDIUM": 4,
        "LOW": 2,
        "INFO": 1,
    }

    @classmethod
    def analyze_findings_dossier(
        cls,
        target: Target,
        findings: List[Finding],
    ) -> Dict[str, Any]:
        """
        Synthesize technical findings into an executive briefing,
        business impact assessment, prioritized action plan, and communication proposal.
        """
        if not findings:
            return {
                "health_score": 100,
                "executive_summary": f"Audit of {target.name} ({target.domain}) identified no critical or notable anomalies across all executed inspections.",
                "business_impact": "The digital asset meets operational, technical, and regulatory criteria inspected.",
                "remediation_roadmap": [],
                "outreach_proposal_draft": cls.generate_outreach_draft(target, [], "GENERAL_INQUIRY"),
            }

        # Categorize findings
        by_severity: Dict[str, List[Finding]] = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
        by_audit_type: Dict[str, List[Finding]] = {}

        total_penalty = 0
        for f in findings:
            sev = f.severity.upper() if f.severity else "MEDIUM"
            by_severity.setdefault(sev, []).append(f)
            total_penalty += cls.SEVERITY_WEIGHT.get(sev, 2)

            atype = f.audit_type or "GENERAL"
            by_audit_type.setdefault(atype, []).append(f)

        # Calculate a 0-100 overall health score
        health_score = max(10, min(100, 100 - total_penalty * 2))

        # Executive summary
        crit_count = len(by_severity.get("CRITICAL", []))
        high_count = len(by_severity.get("HIGH", []))
        med_count = len(by_severity.get("MEDIUM", []))
        low_count = len(by_severity.get("LOW", []))
        info_count = len(by_severity.get("INFO", []))

        exec_summary = (
            f"Comprehensive multi-domain inspection of {target.name} ({target.domain}) detected a total of "
            f"{len(findings)} findings ({crit_count} Critical, {high_count} High, {med_count} Medium, "
            f"{low_count} Low, {info_count} Informational). Primary focus areas include "
            f"{', '.join(list(by_audit_type.keys())[:3])}."
        )

        # Business Impact Analysis
        impact_sections = []
        if AuditType.SECURITY.value in by_audit_type:
            sec_f = by_audit_type[AuditType.SECURITY.value]
            impact_sections.append(
                f"Security & Confidentiality: {len(sec_f)} issues identified (e.g. {sec_f[0].title}). "
                "Unaddressed vulnerabilities expose user sessions to potential interception, spoofing, or compliance inquiries."
            )
        if AuditType.PRIVACY_TRANSPARENCY.value in by_audit_type:
            priv_f = by_audit_type[AuditType.PRIVACY_TRANSPARENCY.value]
            impact_sections.append(
                f"Regulatory & Privacy Governance: {len(priv_f)} observations regarding statutory transparency (e.g. {priv_f[0].title}). "
                "Ensuring transparent privacy policies and consent banners safeguards against statutory enforcement under digital data protection laws."
            )
        if AuditType.MOBILE_COMPATIBILITY.value in by_audit_type or AuditType.UI_UX.value in by_audit_type:
            ui_count = len(by_audit_type.get(AuditType.MOBILE_COMPATIBILITY.value, [])) + len(by_audit_type.get(AuditType.UI_UX.value, []))
            impact_sections.append(
                f"User Experience & Conversion: {ui_count} layout and touch issues identified. "
                "Sub-optimal mobile experiences elevate bounce rates and lower customer inquiries on smartphones."
            )
        if AuditType.CONTENT_QUALITY.value in by_audit_type or AuditType.MISINFORMATION.value in by_audit_type:
            c_count = len(by_audit_type.get(AuditType.CONTENT_QUALITY.value, [])) + len(by_audit_type.get(AuditType.MISINFORMATION.value, []))
            impact_sections.append(
                f"Brand Credibility & Editorial Integrity: {c_count} content observations noted. "
                "Replacing dummy placeholders and substantiating superlative claims fortifies institutional reputation."
            )

        business_impact_text = " ".join(impact_sections) if impact_sections else (
            "General technical findings that affect routine maintenance, crawlability, and search discoverability."
        )

        # Prioritized Remediation Roadmap
        roadmap = []
        # Phase 1: Critical & High
        urgent_findings = by_severity.get("CRITICAL", []) + by_severity.get("HIGH", [])
        if urgent_findings:
            roadmap.append({
                "phase": "Phase 1: Immediate Remediation (Days 1–7)",
                "priority": "HIGH",
                "actions": [f"{f.title}: {f.remediation_guidance or f.description}" for f in urgent_findings[:5]],
            })

        # Phase 2: Medium
        med_findings = by_severity.get("MEDIUM", [])
        if med_findings:
            roadmap.append({
                "phase": "Phase 2: Core Enhancements (Days 8–21)",
                "priority": "MEDIUM",
                "actions": [f"{f.title}: {f.remediation_guidance or f.description}" for f in med_findings[:5]],
            })

        # Phase 3: Quality of Life & Polish
        other_findings = by_severity.get("LOW", []) + by_severity.get("INFO", [])
        if other_findings:
            roadmap.append({
                "phase": "Phase 3: Editorial Polish & Maintenance (Days 22–30)",
                "priority": "LOW",
                "actions": [f"{f.title}: {f.remediation_guidance or f.description}" for f in other_findings[:5]],
            })

        # Determine proposal type: if critical security findings exist, format as Responsible Security Disclosure; else Business Improvement Proposal
        proposal_type = "SECURITY_DISCLOSURE" if urgent_findings and any(f.audit_type == AuditType.SECURITY.value for f in urgent_findings) else "BUSINESS_PROPOSAL"
        outreach_draft = cls.generate_outreach_draft(target, findings, proposal_type)

        return {
            "health_score": health_score,
            "executive_summary": exec_summary,
            "business_impact": business_impact_text,
            "remediation_roadmap": roadmap,
            "outreach_proposal_draft": outreach_draft,
        }

    @classmethod
    def generate_outreach_draft(
        cls,
        target: Target,
        findings: List[Finding],
        proposal_type: str = "BUSINESS_PROPOSAL",
    ) -> Dict[str, str]:
        """
        Generate courteous, professional, non-intrusive email correspondence draft.
        Never dispatches autonomously; presented solely for user review and approval.
        """
        top_issues = [f"• {f.title}" for f in findings[:4]]
        issues_summary = "\n".join(top_issues) if top_issues else "• General technical and accessibility hygiene improvements"

        if proposal_type == "SECURITY_DISCLOSURE":
            subject = f"Responsible Disclosure: Non-Intrusive Security Observations on {target.domain}"
            body = (
                f"Dear Technical Team at {target.name},\n\n"
                f"I am writing to share several security hygiene and configuration observations identified "
                f"during an authorized / non-intrusive assessment of {target.domain}.\n\n"
                f"Key areas observed include:\n"
                f"{issues_summary}\n\n"
                f"All testing was non-destructive and adheres strictly to ethical research standards. "
                f"Detailed reproduction steps and remediation guidance are available in the accompanying audit dossier.\n\n"
                f"Please let me know the appropriate contact channel or secure PGP address if you would like me to transmit the complete report.\n\n"
                f"Sincerely,\n"
                f"Independent Security & Quality Research Team"
            )
        else:
            subject = f"Technical Audit & Website Enhancement Proposal — {target.name}"
            body = (
                f"Dear Management Team at {target.name},\n\n"
                f"We recently performed an independent, non-intrusive quality and performance audit across your web asset ({target.domain}).\n\n"
                f"We identified several actionable areas to improve user experience, mobile compatibility, and digital compliance:\n"
                f"{issues_summary}\n\n"
                f"Resolving these items can improve your search visibility, page loading speed, and customer conversion rates.\n\n"
                f"We have prepared a complete audit dossier and would welcome the opportunity to discuss assisting your engineering team with implementation.\n\n"
                f"Best regards,\n"
                f"Digital Quality & Systems Audit Team"
            )

        return {
            "proposal_type": proposal_type,
            "subject": subject,
            "body": body,
        }

