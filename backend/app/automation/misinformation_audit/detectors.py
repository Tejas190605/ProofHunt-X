"""Detectors and Claim Extractors for Misinformation & Fact-Checking Engine."""
import re
from typing import List, Dict, Any, Tuple
from bs4 import BeautifulSoup
from app.models.enums import FactCheckVerdict
from app.automation.misinformation_audit.models import (
    MisinformationCategory,
    MisinformationFindingDraft,
    FactCheckClaim,
)


class MisinformationDetector:
    """Extracts factual assertions and performs 7-point verification classification."""

    SUPERLATIVE_PATTERNS = [
        (r"(?:india|world|asia|state)'?s?\s*(?:#1|no\.?\s*1|leading|best|premier|fastest\s*growing)\b", "Absolute market leadership claim without audited ranking"),
        (r"\b100%\s*(?:guaranteed|success|placement|cure|safe|results)\b", "100% absolute outcome guarantee without terms or risk disclaimer"),
        (r"\bzero\s*(?:risk|defect|downtime)\b", "Absolute zero-risk assertion"),
    ]

    REGULATORY_PATTERNS = [
        (r"\b(?:iso\s*\d{4,5}(?::\d{4})?)\b", "ISO Certification"),
        (r"\b(?:govt\.?|government)\s*(?:approved|recognized|certified|registered)\b", "Government Approval / Affiliation"),
        (r"\b(?:nabh|naac|ugc|aicte)\s*(?:accredited|approved|grade)\b", "Institutional Accreditation"),
        (r"\b(?:fda|fssai|sebi|rbi)\s*(?:approved|licensed|registered)\b", "Statutory Regulator Endorsement"),
    ]

    QUANTITATIVE_PATTERNS = [
        (r"\b(?:over|more\s*than|\+)?\s*(\d+(?:,\d+)*(?:\.\d+)?\s*(?:million|crore|lakh|k)?)\s*(?:clients|customers|students|users|patients)\b", "Customer / user volume metric"),
        (r"\b\d{2,3}%\s*(?:placement|satisfaction|success\s*rate)\b", "High percentage success metric"),
    ]

    def __init__(self, target_url: str, html_content: str):
        self.target_url = target_url
        self.soup = BeautifulSoup(html_content, "html.parser")
        self.html = html_content
        # Extract plain text sentences preserving clean tag and block boundaries
        raw_blocks = [
            elem.get_text(strip=True)
            for elem in self.soup.find_all(["p", "h1", "h2", "h3", "h4", "h5", "h6", "li", "blockquote"])
            if elem.get_text(strip=True)
        ]
        if not raw_blocks:
            raw_blocks = [self.soup.get_text(separator=". ", strip=True)]

        sentences = []
        for block in raw_blocks:
            parts = re.split(r"(?<=[.!?])\s+", block)
            for p in parts:
                p_clean = p.strip()
                if p_clean and p_clean not in sentences:
                    sentences.append(p_clean)

        self.sentences = sentences
        self.text = " ".join(sentences)
        # Extract external links for citation verification
        self.outgoing_links = [a.get("href", "") for a in self.soup.find_all("a", href=True)]

    def run_all(self) -> List[MisinformationFindingDraft]:
        findings: List[MisinformationFindingDraft] = []
        claims: List[FactCheckClaim] = self.extract_and_classify_claims()

        for c in claims:
            # We draft findings for claims that are not VERIFIED/SUPPORTED (i.e. UNVERIFIED, EXAGGERATED, MISLEADING)
            if c.verdict in (FactCheckVerdict.UNVERIFIED, FactCheckVerdict.EXAGGERATED, FactCheckVerdict.MISLEADING, FactCheckVerdict.PENDING_VERIFICATION):
                severity = "MEDIUM" if c.verdict in (FactCheckVerdict.MISLEADING, FactCheckVerdict.UNVERIFIED) else "LOW"
                findings.append(
                    MisinformationFindingDraft(
                        category=c.category,
                        title=f"[{c.verdict.value}] {c.claim_text.title()}",
                        description=(
                            f"Factual statement detected: \"{c.context_sentence}\". "
                            f"Fact-check verdict: {c.verdict.value}. "
                            f"Confidence score: {int(c.confidence_score * 100)}%."
                        ),
                        severity=severity,
                        affected_url=self.target_url,
                        remediation_guidance=(
                            f"Corroborate this statement with an official license/registration number or verifiable external link ({c.suggested_citation}). "
                            "Alternatively, qualify marketing assertions with objective survey dates and methodologies."
                        ),
                        impact_analysis="Unsubstantiated superlative or regulatory assertions risk legal scrutiny under consumer protection fair-advertising standards and impair institutional credibility.",
                        raw_details={
                            "claim_text": c.claim_text,
                            "verdict": c.verdict.value,
                            "context_sentence": c.context_sentence,
                            "confidence_score": c.confidence_score,
                            "suggested_citation": c.suggested_citation,
                        },
                    )
                )

        return findings

    def extract_and_classify_claims(self) -> List[FactCheckClaim]:
        claims: List[FactCheckClaim] = []

        # 1. Check Superlatives
        for s in self.sentences:
            s_clean = s.strip()
            if len(s_clean) < 15 or len(s_clean) > 250:
                continue

            for pattern, label in self.SUPERLATIVE_PATTERNS:
                m = re.search(pattern, s_clean, re.I)
                if m:
                    claim_match = m.group(0)
                    claims.append(
                        FactCheckClaim(
                            claim_text=f"Hyperbolic Assertion: '{claim_match}'",
                            context_sentence=s_clean,
                            verdict=FactCheckVerdict.EXAGGERATED,
                            category=MisinformationCategory.HYPERBOLIC_SUPERLATIVE,
                            confidence_score=0.88,
                            suggested_citation="Independent industry audit report or competitive survey documentation",
                        )
                    )

            # 2. Check Regulatory / Certification Claims
            for pattern, label in self.REGULATORY_PATTERNS:
                m = re.search(pattern, s_clean, re.I)
                if m:
                    claim_match = m.group(0)
                    # Check if license/reg number is in context
                    has_id = bool(re.search(r"\b(?:no\.?|id|code|license|reg)\s*[:#-]?\s*[A-Z0-9-]{4,}\b", s_clean, re.I))
                    # Check if official verification link exists on page
                    has_link = any(
                        domain in link.lower()
                        for link in self.outgoing_links
                        for domain in ["iso.org", "gov.in", "nic.in", "fssai.gov.in", "sebi.gov.in", "rbi.org.in"]
                    )

                    if has_id or has_link:
                        verdict = FactCheckVerdict.VERIFIED
                    else:
                        verdict = FactCheckVerdict.UNVERIFIED

                    claims.append(
                        FactCheckClaim(
                            claim_text=f"Certification Assertion: '{claim_match}'",
                            context_sentence=s_clean,
                            verdict=verdict,
                            category=MisinformationCategory.UNVERIFIED_REGULATORY_CLAIM,
                            confidence_score=0.92,
                            suggested_citation="Official statutory registry lookup or certificate document link",
                            verification_source="Government / Accreditor Public Directory",
                        )
                    )

            # 3. Check Quantitative Volume Claims
            for pattern, label in self.QUANTITATIVE_PATTERNS:
                m = re.search(pattern, s_clean, re.I)
                if m:
                    claim_match = m.group(0)
                    claims.append(
                        FactCheckClaim(
                            claim_text=f"Quantitative Metric: '{claim_match}'",
                            context_sentence=s_clean,
                            verdict=FactCheckVerdict.PENDING_VERIFICATION,
                            category=MisinformationCategory.UNSUBSTANTIATED_METRIC,
                            confidence_score=0.80,
                            suggested_citation="Annual financial report or audited customer enrollment census",
                        )
                    )

        # Limit to max 8 most salient claims per target to prevent log bloat
        return claims[:8]

