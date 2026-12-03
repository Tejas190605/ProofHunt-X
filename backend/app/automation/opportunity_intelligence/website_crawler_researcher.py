"""
Official Website Opportunity Researcher.

Scans official website pages, navigation links, and policy endpoints to discover:
- Vulnerability Disclosure Policies (VDPs)
- Responsible disclosure pages
- Hall of Fame / Security Acknowledgment lists
- Website feedback & accessibility channels
"""
import re
from urllib.parse import urljoin, urlparse
from typing import List, Dict, Any, Optional
import httpx
from bs4 import BeautifulSoup

from app.automation.opportunity_intelligence.models import (
    OpportunityDraft,
    OpportunityCategory,
    OpportunityRewardType,
    ProgramOperator,
)


class WebsiteCrawlerResearcher:
    """Discovers disclosure policies and feedback channels from target web assets."""

    POLICY_CANDIDATE_PATHS = [
        "/security",
        "/responsible-disclosure",
        "/vulnerability-disclosure",
        "/bug-bounty",
        "/disclosure-policy",
        "/hall-of-fame",
        "/acknowledgments",
        "/accessibility",
        "/feedback",
    ]

    @classmethod
    async def research(cls, base_url: str, client: httpx.AsyncClient) -> List[OpportunityDraft]:
        """Probes common disclosure paths and extracts program details."""
        opportunities: List[OpportunityDraft] = []
        domain = urlparse(base_url).hostname or "target.local"

        # 1. Inspect Candidate Paths
        for path in cls.POLICY_CANDIDATE_PATHS:
            target_url = urljoin(base_url, path)
            try:
                res = await client.get(target_url, timeout=4.0, follow_redirects=True)
                if res.status_code == 200:
                    html = res.text
                    soup = BeautifulSoup(html, "html.parser")
                    title = soup.title.string.strip() if soup.title and soup.title.string else f"{domain} {path}"
                    body_text = soup.get_text()

                    # Filter out generic 404 pages that return 200
                    if len(body_text) < 100 or "not found" in title.lower() or "page not found" in body_text[:500].lower():
                        continue

                    # Analyze page type
                    opp = cls.classify_page(domain, str(res.url), title, body_text)
                    if opp:
                        opportunities.append(opp)
            except Exception:
                continue

        return opportunities

    @classmethod
    def classify_page(cls, domain: str, page_url: str, title: str, body_text: str) -> Optional[OpportunityDraft]:
        """Classifies page content into an appropriate Opportunity category and reward type."""
        lower_body = body_text.lower()
        lower_url = page_url.lower()

        # 1. Hall of Fame / Contributor Recognition
        if any(term in lower_url for term in ["hall-of-fame", "acknowledgments", "security-thanks"]) or "hall of fame" in lower_body[:1000]:
            return OpportunityDraft(
                title=f"{domain} Security Hall of Fame",
                program_name=f"{domain} Recognition Program",
                official_url=page_url,
                program_operator=ProgramOperator.DIRECT.value,
                category=OpportunityCategory.HALL_OF_FAME,
                reward_type=OpportunityRewardType.RECOGNITION_ONLY,
                reward_availability=False,
                recognition_availability=True,
                eligibility_requirements="Valid security vulnerability submission following responsible disclosure rules.",
                scope_description=f"In-scope domains for {domain}.",
                accepted_categories=["Security Vulnerabilities", "Authentication Bypasses"],
                disclosure_requirements="Coordinated disclosure allowing remediation before public release.",
                submission_procedure=f"Refer to submission guidelines at {page_url}",
                contact_channel=page_url,
                source_evidence={
                    "source": "Official Hall of Fame Page",
                    "source_url": page_url,
                    "matched_title": title,
                },
                confidence_score=0.90,
                is_verified=True,
            )

        # 2. Bug Bounty Program (Explicit monetary reward mentions)
        bounty_keywords = ["bug bounty", "bounty reward", "bounty program", "cash reward", "monetary compensation"]
        has_bounty = any(kw in lower_body for kw in bounty_keywords) or "bug-bounty" in lower_url
        if has_bounty:
            # Check if monetary rewards are explicitly offered
            cash_terms = ["$", "usd", "eur", "bounty amount", "minimum bounty", "bounty table"]
            is_monetary = any(ct in lower_body for ct in cash_terms)

            # Estimate bounds if present
            reward_min = 50.0 if is_monetary else 0.0
            reward_max = 1000.0 if is_monetary else 0.0

            match = re.search(r"\$(\d+)(?:\s*-\s*\$?(\d+))?", body_text)
            if match:
                try:
                    val1 = float(match.group(1))
                    val2 = float(match.group(2)) if match.group(2) else val1
                    reward_min = min(val1, val2)
                    reward_max = max(val1, val2)
                except Exception:
                    pass

            return OpportunityDraft(
                title=f"{domain} Bug Bounty Program",
                program_name=f"{domain} Bounty Initiative",
                official_url=page_url,
                program_operator=ProgramOperator.DIRECT.value,
                category=OpportunityCategory.BUG_BOUNTY,
                reward_type=OpportunityRewardType.MONETARY if is_monetary else OpportunityRewardType.RECOGNITION_ONLY,
                reward_availability=is_monetary,
                estimated_reward_min=reward_min,
                estimated_reward_max=reward_max,
                reward_conditions="Rewards awarded based on CVSS severity, impact, and originality.",
                recognition_availability=True,
                eligibility_requirements="First unique researcher to report a reproducible security flaw.",
                scope_description=f"Primary domains and public applications of {domain}.",
                accepted_categories=["OWASP Top 10", "RCE", "SQLi", "Authentication Flaws", "SSRF"],
                disclosure_requirements="Strict adherence to coordinated vulnerability disclosure policy.",
                submission_procedure=f"Submit report via portal or email described at {page_url}",
                contact_channel=page_url,
                source_evidence={
                    "source": "Official Bug Bounty Page",
                    "source_url": page_url,
                    "monetary_indicated": is_monetary,
                },
                confidence_score=0.90,
                is_verified=True,
            )

        # 3. Vulnerability Disclosure Policy (VDP) / Responsible Disclosure
        if any(term in lower_url for term in ["security", "disclosure", "vulnerability"]) or "vulnerability disclosure" in lower_body[:1000] or "responsible disclosure" in lower_body[:1000]:
            safe_harbor = "safe harbor" in lower_body or "legal action" in lower_body
            return OpportunityDraft(
                title=f"{domain} Vulnerability Disclosure Policy (VDP)",
                program_name=f"{domain} Responsible Disclosure",
                official_url=page_url,
                program_operator=ProgramOperator.DIRECT.value,
                category=OpportunityCategory.VDP,
                reward_type=OpportunityRewardType.UNPAID_DISCLOSURE,
                reward_availability=False,
                recognition_availability="acknowledg" in lower_body or "hall of fame" in lower_body,
                eligibility_requirements="Good-faith research without disruption of production services.",
                scope_description=f"All systems and digital services owned by {domain}.",
                accepted_categories=["Vulnerabilities and Security Flaws"],
                disclosure_requirements=f"Safe harbor: {'Explicitly supported' if safe_harbor else 'Standard responsible disclosure guidelines'}.",
                submission_procedure=f"Follow instructions at {page_url}",
                contact_channel=page_url,
                source_evidence={
                    "source": "Official VDP Page",
                    "source_url": page_url,
                    "safe_harbor_detected": safe_harbor,
                },
                confidence_score=0.85,
                is_verified=True,
            )

        # 4. Accessibility Feedback Channel
        if "accessibility" in lower_url or "accessibility statement" in lower_body[:1000]:
            return OpportunityDraft(
                title=f"{domain} Accessibility Feedback Channel",
                program_name=f"{domain} Accessibility Policy",
                official_url=page_url,
                program_operator=ProgramOperator.DIRECT.value,
                category=OpportunityCategory.ACCESSIBILITY_FEEDBACK,
                reward_type=OpportunityRewardType.GENERAL_FEEDBACK,
                reward_availability=False,
                recognition_availability=False,
                eligibility_requirements="User reports regarding WCAG compliance, screen reader support, or navigation barriers.",
                scope_description=f"Web user interfaces of {domain}.",
                accepted_categories=["Accessibility Barriers", "Screen Reader Issues", "Keyboard Navigation Deficiencies"],
                disclosure_requirements="Submit feedback to help improve accessible web experiences.",
                submission_procedure=f"Submit via feedback channel at {page_url}",
                contact_channel=page_url,
                source_evidence={
                    "source": "Official Accessibility Page",
                    "source_url": page_url,
                },
                confidence_score=0.85,
                is_verified=True,
            )

        return None

