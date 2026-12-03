"""Detectors for Commercial Website Quality, Contact Clarity & Trust Signals."""
import re
from typing import List, Dict, Any
from bs4 import BeautifulSoup
from app.automation.business_quality_audit.models import (
    BusinessQualityCategory,
    BusinessQualityFindingDraft,
)


class BusinessQualityDetector:
    """Evaluates business website completeness, customer accessibility, support channels, and trust indicators."""

    def __init__(self, target_url: str, html_content: str):
        self.target_url = target_url
        self.soup = BeautifulSoup(html_content, "html.parser")
        self.html = html_content
        self.text = self.soup.get_text(separator=" ", strip=True)
        self.links = self.soup.find_all("a", href=True)

    def run_all(self) -> List[BusinessQualityFindingDraft]:
        findings: List[BusinessQualityFindingDraft] = []
        findings.extend(self.check_contact_completeness())
        findings.extend(self.check_business_hours())
        findings.extend(self.check_support_channels())
        findings.extend(self.check_trust_signals())
        return findings

    def check_contact_completeness(self) -> List[BusinessQualityFindingDraft]:
        """Verify presence of clickable telephone (tel:), email (mailto:), and interactive form."""
        findings = []
        has_tel_link = any(a["href"].lower().startswith("tel:") for a in self.links)
        has_plaintext_phone = bool(
            re.search(r"\b(?:\+?91[\s-]?)?[6-9]\d{9}\b|\b\d{3}[-\s]?\d{3}[-\s]?\d{4}\b", self.text)
        )
        has_mail_link = any(a["href"].lower().startswith("mailto:") for a in self.links)
        has_plaintext_email = bool(
            re.search(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", self.text)
        )
        has_form = bool(self.soup.find("form"))

        missing = []
        if not has_tel_link:
            missing.append("clickable telephone link (tel:)" if has_plaintext_phone else "direct telephone link")
        if not has_mail_link:
            missing.append("clickable email link (mailto:)" if has_plaintext_email else "direct email address")
        if not has_form:
            missing.append("interactive inquiry/contact form")

        if missing:
            findings.append(
                BusinessQualityFindingDraft(
                    category=BusinessQualityCategory.INCOMPLETE_CONTACT_INFO,
                    title=f"Incomplete Inbound Contact Channels ({', '.join(missing)})",
                    description=f"The website lacks clickable or interactive contact mechanisms: {', '.join(missing)}. Prospective customers cannot readily establish communication.",
                    severity="MEDIUM" if len(missing) >= 2 else "LOW",
                    affected_url=self.target_url,
                    remediation_guidance="Provide clickable `tel:` links, `mailto:` channels, and an interactive contact form in the footer or contact section.",
                    impact_analysis="Reduces lead conversion, frustrates mobile users unable to tap plaintext phone numbers, and increases bounce rates.",
                    raw_details={
                        "missing_channels": missing,
                        "plaintext_phone_only": has_plaintext_phone and not has_tel_link,
                        "plaintext_email_only": has_plaintext_email and not has_mail_link,
                    },
                )
            )
        return findings

    def check_business_hours(self) -> List[BusinessQualityFindingDraft]:
        """Check for disclosed operating hours strictly when physical walk-in indicators exist."""
        findings = []
        has_hours = bool(
            re.search(r"\b(?:working\s*hours|business\s*hours|operating\s*hours|office\s*hours|mon(?:day)?\s*[-–to]\s*fri(?:day)?|am\s*[-–to]\s*\d+\s*pm|\b24/7\b|open\s*daily)\b", self.text, re.I)
        )
        text_lower = self.text.lower()
        has_physical_presence = any(k in text_lower for k in [
            "store locator", "visit our store", "showroom", "walk-in", "retail branch", "our clinic"
        ])

        if not has_hours and has_physical_presence:
            findings.append(
                BusinessQualityFindingDraft(
                    category=BusinessQualityCategory.MISSING_BUSINESS_HOURS,
                    title="Operating Business Hours Not Specified",
                    description="The site references physical storefront/office visits without disclosing operating hours or service availability windows.",
                    severity="INFO",
                    affected_url=self.target_url,
                    remediation_guidance="Display operating days and support hours (e.g. 'Monday to Friday: 9:00 AM - 6:00 PM') on the contact page and footer.",
                    impact_analysis="Visitors travelling to physical locations or calling support may experience avoidable delays.",
                    raw_details={"has_physical_presence": True},
                )
            )
        return findings

    def check_support_channels(self) -> List[BusinessQualityFindingDraft]:
        """Only flag absence of FAQ/chat when a site ALSO lacks direct form and email contact."""
        findings = []
        has_faq = bool(
            re.search(r"\b(?:frequently\s*asked\s*questions|faq|help\s*center|knowledge\s*base)\b", self.text, re.I)
            or any("faq" in a["href"].lower() for a in self.links)
        )
        has_chat = bool(
            re.search(r"\b(?:crisp|tawk|zendesk|intercom|drift|livechat|whatsapp)\b", self.html, re.I)
            or any("wa.me" in a["href"].lower() or "whatsapp" in a["href"].lower() for a in self.links)
        )
        has_direct_contact = bool(
            self.soup.find("form")
            or any(a["href"].lower().startswith(("mailto:", "tel:")) for a in self.links)
        )

        if not has_faq and not has_chat and not has_direct_contact:
            findings.append(
                BusinessQualityFindingDraft(
                    category=BusinessQualityCategory.ABSENT_CUSTOMER_SUPPORT,
                    title="Absence of Customer Support or Self-Service Channel",
                    description="No contact form, clickable email/phone link, FAQ section, or live chat channel was detected on the page.",
                    severity="LOW",
                    affected_url=self.target_url,
                    remediation_guidance="Provide at least one verifiable support path (contact form, clickable email/phone, or FAQ page).",
                    impact_analysis="Visitors cannot reach the organization or locate self-service guidance.",
                    raw_details={"has_faq": has_faq, "has_chat": has_chat, "has_direct_contact": has_direct_contact},
                )
            )
        return findings

    def check_trust_signals(self) -> List[BusinessQualityFindingDraft]:
        """Flag sparse trust/identity cues only on commercial storefront/checkout pages lacking identity disclosures."""
        findings = []
        text_lower = self.text.lower()
        is_ecommerce = any(k in text_lower for k in ["add to cart", "buy now", "checkout", "shopping cart"])
        if not is_ecommerce:
            return findings

        has_testimonials = bool(
            re.search(r"\b(?:testimonials?|what\s*our\s*clients\s*say|reviews|client\s*feedback)\b", self.text, re.I)
            or self.soup.find(attrs={"class": re.compile(r"testimonial|review", re.I)})
        )
        has_corporate_id = bool(
            re.search(r"\b(?:cin\s*[:#-]?\s*[LU]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}|gst(?:in)?\s*[:#-]?\s*\d{2}[A-Z]{5}\d{4}[A-Z]{1}[A-Z0-9]{3})\b", self.text, re.I)
            or any(k in a["href"].lower() for a in self.links for k in ["about", "contact", "terms", "privacy"])
        )

        if not has_testimonials and not has_corporate_id:
            findings.append(
                BusinessQualityFindingDraft(
                    category=BusinessQualityCategory.LACK_OF_TRUST_SIGNALS,
                    title="Sparse Commercial Trust Signals & Accreditation",
                    description="Active checkout/storefront markup lacks visible corporate identity links, policies, or verified customer trust signals.",
                    severity="INFO",
                    affected_url=self.target_url,
                    remediation_guidance="Provide clear corporate identity/legal disclosures and verified customer trust signals.",
                    impact_analysis="Prospective buyers hesitate during checkout when merchant identity signals are absent.",
                    raw_details={"is_ecommerce": True},
                )
            )
        return findings

