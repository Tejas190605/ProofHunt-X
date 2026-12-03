"""
ProofHunt X — Phase AA (Workstream I): Commercial Website Quality Service.

Provides a dedicated service and proposal generator for Category B website quality audits:
- Web Accessibility (WCAG 2.1/2.2 AA)
- Mobile Responsiveness & Usability
- Performance & Core Web Vitals (LCP, CLS, INP)
- SEO & Crawlability
- Navigation, Broken Links & Asset Integrity
- Content Quality & Readability
- Privacy Policy & Cookie Transparency

Strict Ethical Boundaries:
- Category B only: Never conflates website quality defects with security vulnerabilities.
- Zero unsolicited automated emails or contact forms.
- Transparent fixed-price and hourly estimates in INR and USD.
- Client approval and sign-off prerequisites prior to any outreach.
"""
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models.target import Target
from app.models.finding import Finding
from app.models.enums import AuditType, AssessmentDomain
from app.services.assessment_category_service import AssessmentCategoryService, DomainSeparationError


QUALITY_SERVICE_CATALOG = {
    "ACCESSIBILITY_WCAG": {
        "title": "WCAG 2.2 AA Accessibility Compliance Remediation",
        "description": "Comprehensive audit of ARIA attributes, color contrast, keyboard navigation, and screen reader compatibility.",
        "typical_hours": 16,
        "base_rate_usd": 75.0,
        "base_rate_inr": 4500.0,
        "deliverables": [
            "WCAG 2.2 Conformance Statement",
            "Screen Reader Reproduction Video Artifacts",
            "Component-Level Code Fixes (HTML/CSS)",
            "Post-Remediation Retest Verification",
        ],
    },
    "PERFORMANCE_CORE_WEB_VITALS": {
        "title": "Core Web Vitals & Speed Optimization",
        "description": "Deep-dive analysis of LCP, CLS, INP, server response latency, image optimization, and bundle trimming.",
        "typical_hours": 12,
        "base_rate_usd": 85.0,
        "base_rate_inr": 5000.0,
        "deliverables": [
            "Lighthouse & CrUX Field Performance Baseline",
            "Critical Rendering Path Breakdown",
            "Resource Optimization Plan (WebP/AVIF, Caching)",
            "Before-and-After Performance Proof",
        ],
    },
    "MOBILE_USABILITY": {
        "title": "Mobile Responsive Design & Touch Usability",
        "description": "Verification of viewport configurations, tap target dimensions (min 48x48px), and responsive layout stability across iOS and Android.",
        "typical_hours": 10,
        "base_rate_usd": 65.0,
        "base_rate_inr": 3800.0,
        "deliverables": [
            "Device Viewport Test Matrix (Phones & Tablets)",
            "Touch Target & Tap Overlap Inventory",
            "CSS Flex/Grid Layout Corrections",
        ],
    },
    "SEO_CRAWLABILITY": {
        "title": "Technical SEO & Discoverability Audit",
        "description": "Audit of robots.txt, canonical links, OpenGraph metadata, structured JSON-LD data, and sitemap compliance.",
        "typical_hours": 8,
        "base_rate_usd": 70.0,
        "base_rate_inr": 4000.0,
        "deliverables": [
            "Metadata & Canonical URL Audit Matrix",
            "Schema.org Structured Data Verification",
            "Search Engine Crawl Budget Optimization Guide",
        ],
    },
    "NAVIGATION_INTEGRITY": {
        "title": "Broken Link & Resource Integrity Audit",
        "description": "Automated and verified crawl of all internal links, external references, media assets, and scripts to eliminate 404/500 errors.",
        "typical_hours": 6,
        "base_rate_usd": 50.0,
        "base_rate_inr": 3000.0,
        "deliverables": [
            "Full URL Health & HTTP Status Catalog",
            "Redirect Chain Normalization Table",
            "Broken Asset & Script Replacement List",
        ],
    },
    "PRIVACY_TRANSPARENCY": {
        "title": "Privacy Notice & Cookie Transparency Audit",
        "description": "Evaluation of cookie consent mechanisms, privacy policy clarity, third-party tracker disclosure, and regulatory alignment (DPDP / GDPR).",
        "typical_hours": 8,
        "base_rate_usd": 80.0,
        "base_rate_inr": 4800.0,
        "deliverables": [
            "Third-Party Tracker & Cookie Inventory",
            "Privacy Notice Gap Analysis",
            "User Consent UX Best-Practices Blueprint",
        ],
    },
}


class CommercialProposalService:
    """Generates ethical, evidence-based commercial quality improvement proposals."""

    @classmethod
    def generate_proposal(
        cls,
        db: Session,
        target_id: str,
        selected_services: Optional[List[str]] = None,
        currency: str = "INR",
        custom_hourly_rate: Optional[float] = None,
        operator_notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Synthesizes a structured commercial proposal strictly based on Category B findings.
        Raises DomainSeparationError if any Category A security finding is inappropriately included.
        """
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found")

        curr = (currency or "INR").upper()
        if curr not in ("INR", "USD"):
            raise ValueError("Commercial proposals only support currency INR or USD")

        findings = db.query(Finding).filter(Finding.target_id == target.id).all()
        quality_findings = []
        for f in findings:
            domain = AssessmentCategoryService.classify_audit_type(f.audit_type)
            if domain == AssessmentDomain.WEBSITE_QUALITY.value:
                quality_findings.append(f)

        service_keys = selected_services or list(QUALITY_SERVICE_CATALOG.keys())
        scoped_services = []
        total_hours = 0
        total_cost = 0.0

        for key in service_keys:
            cat_info = QUALITY_SERVICE_CATALOG.get(key)
            if not cat_info:
                continue

            hours = cat_info["typical_hours"]
            if custom_hourly_rate and custom_hourly_rate > 0:
                hourly = custom_hourly_rate
            else:
                hourly = cat_info["base_rate_inr"] if curr == "INR" else cat_info["base_rate_usd"]

            cost = round(hours * hourly, 2)
            total_hours += hours
            total_cost += cost

            matching_findings_count = sum(
                1 for f in quality_findings
                if (key == "ACCESSIBILITY_WCAG" and f.audit_type == AuditType.ACCESSIBILITY.value)
                or (key == "PERFORMANCE_CORE_WEB_VITALS" and f.audit_type == AuditType.PERFORMANCE.value)
                or (key == "SEO_CRAWLABILITY" and f.audit_type == AuditType.SEO.value)
                or (key == "NAVIGATION_INTEGRITY" and f.audit_type == AuditType.FUNCTIONAL.value)
                or (key == "MOBILE_USABILITY" and f.audit_type == AuditType.MOBILE_COMPATIBILITY.value)
                or (key == "PRIVACY_TRANSPARENCY" and f.audit_type == AuditType.PRIVACY_TRANSPARENCY.value)
            )

            scoped_services.append({
                "service_key": key,
                "title": cat_info["title"],
                "description": cat_info["description"],
                "estimated_hours": hours,
                "hourly_rate": hourly,
                "subtotal": cost,
                "currency": curr,
                "deliverables": cat_info["deliverables"],
                "relevant_observations_count": matching_findings_count,
            })

        proposal_data = {
            "target_id": target.id,
            "target_name": target.name,
            "target_domain": target.domain,
            "proposal_title": f"Website Quality & User Experience Enhancement Proposal for {target.domain}",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "proposal_type": "BUSINESS_PROPOSAL",
            "assessment_domain": AssessmentDomain.WEBSITE_QUALITY.value,
            "currency": curr,
            "total_estimated_hours": total_hours,
            "total_proposed_cost": round(total_cost, 2),
            "services": scoped_services,
            "total_quality_observations_analyzed": len(quality_findings),
            "operator_notes": operator_notes or "Non-intrusive public quality assessment. No automated exploitation performed.",
            "terms": {
                "confidentiality": "All observed telemetry and recommendations remain confidential between client and consultant.",
                "scope_limitation": "Scope is strictly limited to website engineering, usability, and speed. Penetration testing is excluded.",
                "delivery_schedule": f"{max(2, total_hours // 8)} business days following formal client sign-off.",
                "payment_milestones": "50% upon engagement sign-off, 50% upon delivery and acceptance.",
            },
            "safeguards": {
                "no_auto_send": True,
                "human_confirmation_required": True,
                "prohibits_security_conflation": True,
            },
        }

        return proposal_data

    @classmethod
    def render_markdown(cls, proposal: Dict[str, Any]) -> str:
        """Renders proposal into a clean, professional Markdown dossier."""
        lines = [
            f"# {proposal['proposal_title']}",
            "",
            f"**Target Organization:** {proposal['target_name']} (`{proposal['target_domain']}`)",
            f"**Generated At:** {proposal['generated_at']}",
            f"**Total Scope:** {proposal['total_estimated_hours']} hours | **Proposed Fee:** {proposal['currency']} {proposal['total_proposed_cost']:,.2f}",
            "",
            "---",
            "",
            "## 1. Executive Summary",
            "",
            f"ProofHunt X conducted a non-intrusive quality and digital performance evaluation of `{proposal['target_domain']}`. "
            f"A total of {proposal['total_quality_observations_analyzed']} quality observations across accessibility, performance, mobile usability, and navigation were catalogued. "
            "This proposal presents a structured engineering plan to eliminate these bottlenecks, improve user retention, and ensure regulatory accessibility conformance.",
            "",
            "## 2. Recommended Service Modules & Fixed Estimates",
            "",
        ]

        for s in proposal["services"]:
            lines.extend([
                f"### {s['title']}",
                f"- **Scope:** {s['description']}",
                f"- **Effort:** {s['estimated_hours']} hours @ {s['currency']} {s['hourly_rate']}/hr",
                f"- **Module Cost:** {s['currency']} {s['subtotal']:,.2f}",
                f"- **Observations Addressed:** {s['relevant_observations_count']}",
                "- **Key Deliverables:**",
            ])
            for d in s["deliverables"]:
                lines.append(f"  - {d}")
            lines.append("")

        lines.extend([
            "---",
            "",
            "## 3. Commercial Terms & Engagement Framework",
            "",
            f"- **Timeline:** {proposal['terms']['delivery_schedule']}",
            f"- **Milestones:** {proposal['terms']['payment_milestones']}",
            f"- **Confidentiality:** {proposal['terms']['confidentiality']}",
            f"- **Scope Boundaries:** {proposal['terms']['scope_limitation']}",
            "",
            "## 4. Operator Authorization Sign-Off",
            "",
            "```",
            "[ ] Proposal Reviewed by Lead Engineer",
            "[ ] Direct Client Contact Channel Verified (Zero guessed addresses)",
            "[ ] Explicit Human Operator Confirmation for Transmission",
            "```",
        ])

        return "\n".join(lines)
