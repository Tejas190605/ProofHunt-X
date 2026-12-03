"""
ProofHunt X — Phase X (Workstream C): Engagement & Assessment Category Separation Service.

Enforces strict operational, methodological, and reporting separation between:
- Category A (SECURITY_RESEARCH): Authorized technical security research and
  coordinated vulnerability disclosure (OWASP WSTG aligned).
- Category B (WEBSITE_QUALITY): Non-security website engineering, accessibility,
  SEO, performance, broken link, UX, and privacy-transparency assessments.

Under no circumstances may Category B quality observations be presented as security
vulnerabilities, nor may Category A security vulnerability reports carry commercial
service proposals or guessed placeholder recipients.
"""
import re
from typing import Any, Dict, List, Optional

from app.models.enums import (
    AssessmentDomain,
    AuditType,
    ReportTemplate,
)


class DomainSeparationError(ValueError):
    """Raised when an operation mixes Category A Security Research with Category B Commercial/Quality flows."""


SECURITY_AUDIT_TYPES = frozenset({AuditType.SECURITY.value})
QUALITY_AUDIT_TYPES = frozenset({
    AuditType.FUNCTIONAL.value,
    AuditType.ACCESSIBILITY.value,
    AuditType.SEO.value,
    AuditType.PERFORMANCE.value,
    AuditType.UI_UX.value,
    AuditType.CONTENT_QUALITY.value,
    AuditType.MISINFORMATION.value,
    AuditType.MOBILE_COMPATIBILITY.value,
    AuditType.TECH_INTELLIGENCE.value,
    AuditType.PRIVACY_TRANSPARENCY.value,
    AuditType.BUSINESS_QUALITY.value,
})

SECURITY_REPORT_TEMPLATES = frozenset({
    ReportTemplate.STANDARD_DISCLOSURE.value,
    ReportTemplate.SECURITY_DISCLOSURE.value,
    ReportTemplate.TECHNICAL_SECURITY.value,
    ReportTemplate.HACKERONE_DISCLOSURE.value,
    ReportTemplate.BUGCROWD_DISCLOSURE.value,
    ReportTemplate.DIRECT_VDP_EMAIL.value,
    ReportTemplate.CERT_IN_REPORT.value,
    ReportTemplate.EXTERNAL_PORTAL_REPORT.value,
})

QUALITY_REPORT_TEMPLATES = frozenset({
    ReportTemplate.WEBSITE_QUALITY.value,
    ReportTemplate.SEO_PERFORMANCE.value,
    ReportTemplate.ACCESSIBILITY_COMPLIANCE.value,
    ReportTemplate.BUSINESS_PROPOSAL.value,
    ReportTemplate.EXECUTIVE_SUMMARY.value,
    ReportTemplate.TECHNICAL_AUDIT.value,
    ReportTemplate.COMPLETE_DOSSIER.value,
    ReportTemplate.CONSOLIDATED_BATCH.value,
})

GUESSED_DESTINATION_REGEX = re.compile(
    r"^(?:management|admin|info|webmaster|hello)@www\.",
    re.IGNORECASE,
)

COMMERCIAL_LEVERAGE_PATTERNS = (
    re.compile(r"\b(?:pay|invoice|retainer|consulting\s+fee|service\s+fee|paid\s+audit|hire\s+us)\b", re.IGNORECASE),
    re.compile(r"\b(?:urgent\s+breach|exploit\s+publicly|public\s+exposure\s+unless)\b", re.IGNORECASE),
)


class AssessmentCategoryService:
    """Enforces Category A vs Category B separation across findings, reports, and submissions."""

    @classmethod
    def classify_audit_type(cls, audit_type: Optional[str]) -> str:
        norm = (audit_type or "").strip().upper()
        if norm in SECURITY_AUDIT_TYPES:
            return AssessmentDomain.SECURITY_RESEARCH.value
        return AssessmentDomain.WEBSITE_QUALITY.value

    @classmethod
    def classify_report_category(
        cls,
        template_type: Optional[str],
        explicit_category: Optional[str] = None,
    ) -> str:
        if explicit_category:
            clean = explicit_category.strip().upper()
            if clean in ("SECURITY_DISCLOSURE", "WEBSITE_QUALITY"):
                return clean
            if clean == AssessmentDomain.SECURITY_RESEARCH.value:
                return "SECURITY_DISCLOSURE"
        tpl = (template_type or ReportTemplate.WEBSITE_QUALITY.value).strip().upper()
        if tpl in SECURITY_REPORT_TEMPLATES:
            return "SECURITY_DISCLOSURE"
        return "WEBSITE_QUALITY"

    @classmethod
    def assert_finding_domain_consistent(
        cls,
        audit_type: str,
        requested_domain: Optional[str] = None,
    ) -> str:
        """
        Ensures a finding's assessment_domain strictly matches its audit_type:
        non-security engines cannot be labeled SECURITY_RESEARCH vulnerabilities.
        """
        expected = cls.classify_audit_type(audit_type)
        if not requested_domain:
            return expected
        req = requested_domain.strip().upper()
        if req not in (
            AssessmentDomain.SECURITY_RESEARCH.value,
            AssessmentDomain.WEBSITE_QUALITY.value,
        ):
            raise DomainSeparationError(
                f"Invalid assessment_domain '{requested_domain}'. Must be SECURITY_RESEARCH or WEBSITE_QUALITY."
            )
        if expected == AssessmentDomain.WEBSITE_QUALITY.value and req == AssessmentDomain.SECURITY_RESEARCH.value:
            raise DomainSeparationError(
                f"Category B engine '{audit_type}' cannot be classified as Category A SECURITY_RESEARCH vulnerability."
            )
        return req

    @classmethod
    def validate_report_category_separation(
        cls,
        report_category: str,
        includes_commercial_proposal: bool,
        findings: List[Any],
        template_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Enforces strict domain separation on report compilation:
        - SECURITY_DISCLOSURE reports cannot include commercial proposals or pitch wording.
        - Dedicated Category A (`SECURITY_DISCLOSURE`) blocks non-security findings.
        - Dedicated Category B (`WEBSITE_QUALITY` / `BUSINESS_PROPOSAL`) blocks SECURITY findings.
        """
        cat = cls.classify_report_category(template_type, report_category)
        tpl = (template_type or "").strip().upper()

        if cat == "SECURITY_DISCLOSURE" and includes_commercial_proposal:
            raise DomainSeparationError(
                "Category A Security Disclosure Reports strictly prohibit attaching commercial service proposals."
            )

        sec_findings = [f for f in findings if cls.classify_audit_type(getattr(f, "audit_type", "")) == AssessmentDomain.SECURITY_RESEARCH.value]
        qual_findings = [f for f in findings if cls.classify_audit_type(getattr(f, "audit_type", "")) == AssessmentDomain.WEBSITE_QUALITY.value]

        if tpl == ReportTemplate.SECURITY_DISCLOSURE.value and qual_findings:
            raise DomainSeparationError(
                f"SECURITY_DISCLOSURE report cannot mix in {len(qual_findings)} Category B website quality finding(s)."
            )

        if tpl in (ReportTemplate.WEBSITE_QUALITY.value, ReportTemplate.BUSINESS_PROPOSAL.value) and sec_findings:
            raise DomainSeparationError(
                f"{tpl} Category B report cannot mix in {len(sec_findings)} Category A security vulnerability finding(s)."
            )

        return {
            "report_category": cat,
            "security_findings_count": len(sec_findings),
            "quality_findings_count": len(qual_findings),
            "includes_commercial_proposal": bool(includes_commercial_proposal),
        }

    @classmethod
    def validate_submission_separation(
        cls,
        proposal_type: str,
        destination: Optional[str],
        report: Optional[Any] = None,
        finding: Optional[Any] = None,
        status_val: str = "DRAFT",
        manual_approval_by: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> None:
        """
        Prevents mixed security/commercial submissions, guessed `management@www.*` addresses,
        extortionate commercial wording in security disclosures, and unapproved outbound status transitions.
        """
        p_type = (proposal_type or "SECURITY_DISCLOSURE").strip().upper()
        dest = (destination or "").strip()

        if dest and GUESSED_DESTINATION_REGEX.search(dest):
            raise DomainSeparationError(
                f"Guessed generic email pattern '{dest}' is prohibited. Record a verified ContactChannel first."
            )

        if p_type == "BUSINESS_PROPOSAL":
            if report is not None:
                rep_cat = getattr(report, "report_category", None) or cls.classify_report_category(
                    getattr(report, "template_type", None)
                )
                rep_title = (getattr(report, "title", "") or "").lower()
                if rep_cat == "SECURITY_DISCLOSURE" or "security disclosure" in rep_title or "vulnerability disclosure" in rep_title:
                    raise DomainSeparationError(
                        "Cannot attach a Category A Security Disclosure Report to a BUSINESS_PROPOSAL submission."
                    )
            if finding is not None and cls.classify_audit_type(getattr(finding, "audit_type", "")) == AssessmentDomain.SECURITY_RESEARCH.value:
                raise DomainSeparationError(
                    "Cannot use a Category A Security vulnerability finding inside a BUSINESS_PROPOSAL submission."
                )

        if p_type == "SECURITY_DISCLOSURE" and notes:
            for pattern in COMMERCIAL_LEVERAGE_PATTERNS:
                if pattern.search(notes):
                    raise DomainSeparationError(
                        "Commercial fee or manipulative phrasing detected in SECURITY_DISCLOSURE submission notes."
                    )

        non_draft_statuses = {"SUBMITTED", "DELIVERY_CONFIRMED", "ACKNOWLEDGED", "UNDER_REVIEW", "ACCEPTED", "RESOLVED"}
        if status_val.upper() in non_draft_statuses and not (manual_approval_by and manual_approval_by.strip()):
            raise DomainSeparationError(
                "Transitioning an external submission beyond DRAFT/DRAFTED/APPROVED requires explicit `manual_approval_by` operator sign-off."
            )

