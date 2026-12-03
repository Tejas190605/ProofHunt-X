"""Detectors for Privacy, Regulatory Disclosure & Transparency."""
import re
from typing import List, Dict, Any
from bs4 import BeautifulSoup
from app.automation.privacy_transparency_audit.models import (
    PrivacyTransparencyCategory,
    PrivacyTransparencyFindingDraft,
)


class PrivacyTransparencyDetector:
    """Evaluates presence and compliance of privacy notices, terms, cookie disclosures, and business identity."""

    def __init__(self, target_url: str, html_content: str):
        self.target_url = target_url
        self.soup = BeautifulSoup(html_content, "html.parser")
        self.html = html_content
        self.text = self.soup.get_text(separator=" ", strip=True)
        self.links = self.soup.find_all("a", href=True)

    def run_all(self) -> List[PrivacyTransparencyFindingDraft]:
        findings: List[PrivacyTransparencyFindingDraft] = []
        findings.extend(self.check_privacy_policy())
        findings.extend(self.check_terms_of_service())
        findings.extend(self.check_cookie_disclosure())
        findings.extend(self.check_grievance_officer())
        findings.extend(self.check_physical_address())
        findings.extend(self.check_insecure_forms())
        return findings

    def check_privacy_policy(self) -> List[PrivacyTransparencyFindingDraft]:
        """Verify presence of an explicit Privacy Policy link."""
        findings = []
        has_privacy_link = any(
            re.search(r"privacy\s*(?:policy|notice|statement)?", a.get_text(strip=True), re.I)
            or re.search(r"/privacy(?:-policy)?", a["href"], re.I)
            for a in self.links
        )

        if not has_privacy_link:
            findings.append(
                PrivacyTransparencyFindingDraft(
                    category=PrivacyTransparencyCategory.MISSING_PRIVACY_POLICY,
                    title="Missing Dedicated Privacy Policy Link",
                    description="The website does not provide an identifiable link to a Privacy Policy detailing personal data collection, processing, and storage practices.",
                    severity="HIGH",
                    affected_url=self.target_url,
                    remediation_guidance="Publish a comprehensive, transparent Privacy Policy in compliance with statutory data privacy regulations (DPDP Act, GDPR) and link it in the footer.",
                    impact_analysis="Exposes organization to regulatory enforcement penalties and forfeits consumer trust regarding data privacy.",
                )
            )
        return findings

    def check_terms_of_service(self) -> List[PrivacyTransparencyFindingDraft]:
        """Verify Terms of Service presence ONLY when commercial transaction or user signup flows exist."""
        findings = []
        has_commercial_or_signup = bool(
            re.search(r"\b(?:checkout|shopping\s*cart|subscribe|sign\s*up|register|pricing|billing|buy\s*now)\b", self.text, re.I)
        )
        if not has_commercial_or_signup:
            return findings
        has_terms_link = any(
            re.search(r"(?:terms\s*(?:of\s*(?:service|use))?|terms\s*&\s*conditions|t&c)", a.get_text(strip=True), re.I)
            or re.search(r"/terms(?:-of-service|-and-conditions)?", a["href"], re.I)
            for a in self.links
        )

        if not has_terms_link:
            findings.append(
                PrivacyTransparencyFindingDraft(
                    category=PrivacyTransparencyCategory.MISSING_TERMS_OF_SERVICE,
                    title="Missing Terms of Service / Terms & Conditions Link",
                    description="No Terms of Service or Terms & Conditions document could be identified on the site.",
                    severity="MEDIUM",
                    affected_url=self.target_url,
                    remediation_guidance="Draft and publish explicit Terms of Use outlining user rights, acceptable use, liability limitations, and governing jurisdiction.",
                    impact_analysis="Deprives the organization of contractual protection against unauthorized use and consumer liability claims.",
                )
            )
        return findings

    def check_cookie_disclosure(self) -> List[PrivacyTransparencyFindingDraft]:
        """Check for cookie notification / consent mechanism or cookie disclosure page."""
        findings = []
        has_cookie_notice = bool(
            re.search(r"\b(?:cookie\s*policy|cookie\s*settings|manage\s*cookies|we\s*use\s*cookies)\b", self.text, re.I)
            or any("cookie" in a["href"].lower() for a in self.links)
            or self.soup.find(attrs={"id": re.compile(r"cookie|consent", re.I)})
            or self.soup.find(attrs={"class": re.compile(r"cookie-banner|cookie-consent|onetrust", re.I)})
        )

        # Check if third-party tracking scripts are active (e.g. Analytics, FB Pixel, GTM)
        has_tracking = any(
            tracker in self.html.lower()
            for tracker in ["gtag", "google-analytics", "fbevents.js", "hotjar", "clarity.ms"]
        )

        if has_tracking and not has_cookie_notice:
            findings.append(
                PrivacyTransparencyFindingDraft(
                    category=PrivacyTransparencyCategory.MISSING_COOKIE_DISCLOSURE,
                    title="Third-Party Tracking Active Without Cookie Consent Banner",
                    description="The site executes third-party telemetry / tracking scripts without presenting a visible cookie disclosure or consent banner to users.",
                    severity="MEDIUM",
                    affected_url=self.target_url,
                    remediation_guidance="Implement a compliant Consent Management Platform (CMP) that informs users of cookie usage and permits preference management.",
                    impact_analysis="Non-compliance with ePrivacy Directive and digital privacy regulations requiring prior informed consent for non-essential cookies.",
                )
            )
        return findings

    def check_grievance_officer(self) -> List[PrivacyTransparencyFindingDraft]:
        """Check for statutory Grievance Officer / DPO contact disclosure when domain/copy clearly indicates Indian entity."""
        from urllib.parse import urlparse
        findings = []
        has_grievance = bool(
            re.search(r"\b(?:grievance\s*officer|data\s*protection\s*officer|dpo|nodal\s*officer)\b", self.text, re.I)
        )

        hostname = (urlparse(self.target_url).hostname or "").lower()
        is_indian_entity = (
            hostname.endswith(".in")
            or bool(re.search(r"\bindia\b|\bgst(?:in)?\b|\bupi\b|\binr\b", self.text, re.I))
        )

        if is_indian_entity and not has_grievance:
            findings.append(
                PrivacyTransparencyFindingDraft(
                    category=PrivacyTransparencyCategory.MISSING_GRIEVANCE_OFFICER,
                    title="Missing Statutory Grievance Officer Disclosure",
                    description="No designation, email address, or postal address for a Grievance Officer or Data Protection Officer was found on the inspected page.",
                    severity="LOW",
                    affected_url=self.target_url,
                    remediation_guidance="Disclose the name, designation, and contact coordinates of a designated Grievance Officer on public privacy/legal pages where statutorily applicable.",
                    impact_analysis="Regulatory non-compliance risk under statutory privacy grievance redressal mandates if applicable.",
                    raw_details={"hostname": hostname, "requires_manual_verification": True},
                )
            )
        return findings

    def check_physical_address(self) -> List[PrivacyTransparencyFindingDraft]:
        """Check for disclosed physical business address strictly on commercial/registered entity pages."""
        from urllib.parse import urlparse
        findings = []
        hostname = (urlparse(self.target_url).hostname or "").lower()
        has_commercial_entity_cues = (
            hostname.endswith(".in")
            or bool(re.search(r"\b(?:gstin|cin:|pvt\.?\s*ltd|llp|checkout|billing)\b", self.text, re.I))
        )
        if not has_commercial_entity_cues:
            return findings
        has_address = bool(
            self.soup.find("address")
            or re.search(r"\b(?:pincode|pin\s*code|postal\s*code|\b\d{6}\b)\b", self.text, re.I)
            or re.search(r"\b(?:registered\s*office|head\s*office|corporate\s*office)\b", self.text, re.I)
        )
        has_subpage_contact = any(
            any(tok in a["href"].lower() for tok in ["/contact", "/about", "/legal", "/imprint"])
            for a in self.links
        )

        if not has_address:
            findings.append(
                PrivacyTransparencyFindingDraft(
                    category=PrivacyTransparencyCategory.MISSING_PHYSICAL_ADDRESS,
                    title="Absence of Disclosed Physical Business Address"
                    + (" (Check Linked Contact/Legal Page)" if has_subpage_contact else ""),
                    description=(
                        "The inspected page does not display a registered physical office address or postal code."
                        + (" However, a /contact, /about, or /legal subpage link was detected and requires manual verification." if has_subpage_contact else "")
                    ),
                    severity="INFO" if has_subpage_contact else "LOW",
                    affected_url=self.target_url,
                    remediation_guidance="Publish the physical office location in the footer or verified contact page.",
                    impact_analysis="Diminishes institutional transparency when no corporate address is disclosed.",
                    raw_details={"has_subpage_contact": has_subpage_contact, "requires_manual_verification": has_subpage_contact},
                )
            )
        return findings

    def check_insecure_forms(self) -> List[PrivacyTransparencyFindingDraft]:
        """Check if forms with sensitive inputs submit over plain HTTP."""
        findings = []
        forms = self.soup.find_all("form", action=True)
        for idx, form in enumerate(forms):
            action = form["action"].strip().lower()
            if action.startswith("http://"):
                findings.append(
                    PrivacyTransparencyFindingDraft(
                        category=PrivacyTransparencyCategory.INSECURE_FORM_TRANSMISSION,
                        title=f"Form Submits Data Over Insecure HTTP Action ({action[:50]})",
                        description=f"HTML form #{idx + 1} specifies an unencrypted HTTP submission destination, allowing interception of user input.",
                        severity="HIGH",
                        affected_url=self.target_url,
                        component_selector=f"form:nth-of-type({idx + 1})",
                        remediation_guidance="Ensure all form `action` endpoints utilize secure HTTPS protocols.",
                        impact_analysis="User submitted data (credentials, inquiry forms, phone numbers) is subject to plain-text man-in-the-middle sniffing.",
                        raw_details={"action": action},
                    )
                )
        return findings

