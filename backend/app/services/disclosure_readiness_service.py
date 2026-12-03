"""
ProofHunt X — Phase Q: Responsible Disclosure Readiness Service.
Strictly decouples Non-Commercial Responsible Security Disclosures from
Commercial Website Quality Improvement Proposals.
"""
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models import Target, Finding, FindingEvidence
from app.models.enums import AuditType, FindingSeverity

logger = logging.getLogger("proofhuntx.disclosure_readiness")


class EthicalDisclosureViolation(Exception):
    """Raised when commercial solicitation is illegally injected into a security disclosure."""
    pass


class DisclosureReadinessService:
    """
    Prepares professional, ethical disclosures partitioned strictly into:
    - Output A: Responsible Security Disclosure (strictly non-commercial)
    - Output B: Website Quality Improvement Proposal (commercial scope)
    """

    SECURITY_AUDIT_TYPES = {
        AuditType.SECURITY.value,
        "PRIVACY",
        "SECURITY",
    }

    COMMERCIAL_BANNED_KEYWORDS = [
        "consulting fee",
        "advisory fee",
        "service fee",
        "fee required",
        "fee schedule",
        "invoice",
        "pricing",
        "rate card",
        "hourly rate",
        "retainer",
        "payment terms",
        "payment is required",
        "demand payment",
        "compensation required",
        "wire transfer",
        "bounty demanded",
        "bug bounty reward",
        "bounty reward",
        "extortion",
    ]

    @classmethod
    def partition_findings(cls, findings: List[Finding]) -> Tuple[List[Finding], List[Finding]]:
        """
        Splits findings into Security (Category 1) vs Quality/Performance (Category 2).
        """
        security_findings = []
        quality_findings = []

        for f in findings:
            audit_type = (f.audit_type or "").upper()
            title = (f.title or "").lower()
            if audit_type in ("SECURITY", "PRIVACY") or "security" in title or "privacy" in title:
                security_findings.append(f)
            else:
                quality_findings.append(f)

        return security_findings, quality_findings

    @classmethod
    def generate_security_disclosure(
        cls,
        target: Target,
        security_findings: List[Finding],
        cert_in_mode: bool = False,
    ) -> Dict[str, Any]:
        """
        Generates Category 1: Non-Commercial Responsible Security Disclosure.
        Strictly prohibits commercial pitches or payment demands.
        """
        now = datetime.now(timezone.utc)
        items = []

        for f in security_findings:
            evidence_digests = [
                f"{e.evidence_type} (SHA-256: {e.sha256_hash[:16]}...)"
                for e in (f.evidence or [])
                if e.sha256_hash
            ]
            items.append({
                "finding_id": f.id,
                "title": f.title,
                "severity": f.severity,
                "affected_url": f.affected_url,
                "observation": f.description,
                "reproduction_steps": f.reproduction_steps or "Inspect HTTP response headers via standard GET request.",
                "potential_impact": f.impact_analysis or "Theoretical defense-in-depth reduction.",
                "suggested_mitigation": f.remediation_guidance or "Apply standard security hardening guidelines.",
                "evidence_digests": evidence_digests,
                "limitations": "Passive observation only; no penetration testing or intrusive exploitation was performed.",
            })

        markdown_content = f"""# Responsible Security Vulnerability Disclosure

**Target Domain:** `{target.domain}`  
**Organization:** {target.organization or target.name or target.domain}  
**Date of Observation:** {now.strftime("%Y-%m-%d %H:%M UTC")}  
**Research Standard:** ISO/IEC 29147 (Vulnerability Disclosure) & RFC 9116  
**Disclosure Category:** **Category 1 — Non-Commercial Ethical Security Notification**  

---

## 1. Ethical Safe Harbor Statement
This security disclosure is provided strictly in the public interest and in adherence to coordinated vulnerability disclosure principles.
- **Strictly Non-Commercial:** This report is delivered free of charge with zero commercial expectations, solicitations, or fee demands.
- **Passive Research:** All observations were collected using standard, non-intrusive HTTP requests without exploitation, brute-force testing, or denial of service.
- **Confidentiality:** This document is shared solely with the domain owner and competent incident response coordinators (e.g. CERT-In / NCIIPC where applicable).

---

## 2. Technical Findings Summary ({len(items)} Items)

"""
        for idx, item in enumerate(items, 1):
            markdown_content += f"""### {idx}. [{item['severity']}] {item['title']}
- **Affected URL:** `{item['affected_url']}`
- **Technical Observation:** {item['observation']}
- **Reproduction Steps:** {item['reproduction_steps']}
- **Forensic Evidence:** {", ".join(item['evidence_digests']) if item['evidence_digests'] else "Passive HTTP telemetry"}
- **Potential Impact:** {item['potential_impact']}
- **Recommended Remediation:** {item['suggested_mitigation']}
- **Audit Limitations:** {item['limitations']}

---
"""

        markdown_content += """
## 3. Coordinated Disclosure Timeline
We request acknowledgment within 7 business days. We will coordinate remediation timelines prior to any public release or research archive publication.

**Contact:** Independent Security Research Team via ProofHunt X Local Platform  
"""

        # Enforce fail-safe validation: No commercial keywords permitted!
        cls.validate_security_disclosure_cleanliness(markdown_content)

        return {
            "target_domain": target.domain,
            "category": "CATEGORY_1_RESPONSIBLE_SECURITY_DISCLOSURE",
            "is_commercial": False,
            "finding_count": len(items),
            "content_markdown": markdown_content,
            "items": items,
        }

    @classmethod
    def generate_quality_proposal(
        cls,
        target: Target,
        quality_findings: List[Finding],
    ) -> Dict[str, Any]:
        """
        Generates Category 2: Commercial Website Quality Improvement Proposal.
        Covers SEO, accessibility, performance, mobile usability, and UX.
        """
        now = datetime.now(timezone.utc)
        items = []

        for f in quality_findings:
            items.append({
                "title": f.title,
                "category": f.category,
                "audit_type": f.audit_type,
                "affected_url": f.affected_url,
                "observation": f.description,
                "remediation": f.remediation_guidance,
            })

        markdown_content = f"""# Website Digital Quality & Performance Improvement Proposal

**Target Domain:** `{target.domain}`  
**Prepared For:** Digital Experience & Technology Team, {target.organization or target.name or target.domain}  
**Date:** {now.strftime("%Y-%m-%d")}  
**Document Type:** **Category 2 — Commercial Quality Improvement Proposal**  

---

## 1. Executive Summary
An independent digital health assessment was performed across `{target.domain}` focusing on search discoverability (SEO), digital accessibility (WCAG 2.1), Core Web Vitals performance, and mobile responsive usability.

A total of **{len(items)} optimization opportunities** were identified to enhance organic search rankings, user retention, and accessibility compliance.

---

## 2. Key Optimization Areas

"""
        for idx, item in enumerate(items[:20], 1):  # Display top 20
            markdown_content += f"""### {idx}. [{item['audit_type']}] {item['title']}
- **Page:** `{item['affected_url']}`
- **Observation:** {item['observation']}
- **Recommended Action:** {item['remediation']}

"""

        markdown_content += f"""
---

## 3. Proposed Remediation & Support Engagement
Our web engineering and technical SEO advisory practice offers turnkey implementation packages:
1. **Accessibility & WCAG Remediation:** Fix missing alt text, ARIA attributes, color contrast, and empty links.
2. **Mobile Usability & Responsive Fixes:** Eliminate viewport shift, fixed-width overflow, and compact touch targets.
3. **Core Web Vitals & Caching Optimization:** Minimize Total Blocking Time and optimize asset delivery.

*Detailed engagement scope, milestones, and implementation support are available upon request.*
"""

        return {
            "target_domain": target.domain,
            "category": "CATEGORY_2_WEBSITE_QUALITY_PROPOSAL",
            "is_commercial": True,
            "opportunity_count": len(items),
            "content_markdown": markdown_content,
            "items": items,
        }

    @classmethod
    def validate_security_disclosure_cleanliness(cls, content: str) -> bool:
        """
        Fail-safe compliance guardrail.
        Verifies that no commercial solicitation terms appear in a security disclosure.
        """
        content_lower = content.lower()
        for banned in cls.COMMERCIAL_BANNED_KEYWORDS:
            if banned in content_lower:
                raise EthicalDisclosureViolation(
                    f"CRITICAL ETHICAL VIOLATION: Commercial keyword '{banned}' detected inside Security Disclosure! "
                    "Vulnerability reports must remain 100% strictly non-commercial."
                )
        return True
