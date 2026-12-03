"""
RFC 9116 security.txt Opportunity Researcher.

Retrieves and parses /.well-known/security.txt and /security.txt to discover
verified security contacts, disclosure policies, and Hall of Fame acknowledgment links.
"""
from urllib.parse import urljoin, urlparse
from typing import List, Dict, Any, Optional
import httpx

from app.automation.opportunity_intelligence.models import (
    OpportunityDraft,
    OpportunityCategory,
    OpportunityRewardType,
    ProgramOperator,
)


class SecurityTxtResearcher:
    """Discovers opportunities from official RFC 9116 security.txt files."""

    DIRECTIVE_PATHS = [
        "/.well-known/security.txt",
        "/security.txt",
    ]

    @classmethod
    async def research(cls, base_url: str, client: httpx.AsyncClient) -> List[OpportunityDraft]:
        """Probes for security.txt and extracts verified opportunity drafts."""
        opportunities: List[OpportunityDraft] = []
        domain = urlparse(base_url).hostname or "target.local"

        for path in cls.DIRECTIVE_PATHS:
            target_url = urljoin(base_url, path)
            try:
                res = await client.get(target_url, timeout=5.0, follow_redirects=True)
                if res.status_code == 200:
                    text = res.text
                    # Verify RFC 9116 content
                    if "Contact:" in text or "Policy:" in text:
                        parsed = cls.parse_security_txt(text)
                        parsed["source_url"] = str(res.url)

                        # 1. Primary Security Contact & Reporting Channel
                        contacts = parsed.get("Contact", [])
                        primary_contact = contacts[0] if contacts else f"security@{domain}"
                        operator = ProgramOperator.DIRECT.value
                        reward_type = OpportunityRewardType.UNPAID_DISCLOSURE

                        # Detect third-party operator from contact URL
                        for c in contacts:
                            lower_c = c.lower()
                            if "hackerone.com" in lower_c:
                                operator = ProgramOperator.HACKERONE.value
                            elif "bugcrowd.com" in lower_c:
                                operator = ProgramOperator.BUGCROWD.value
                            elif "intigriti.com" in lower_c:
                                operator = ProgramOperator.INTIGRITI.value
                            elif "yeswehack.com" in lower_c:
                                operator = ProgramOperator.YESWEHACK.value
                            elif "openbugbounty.org" in lower_c:
                                operator = ProgramOperator.OPEN_BUG_BOUNTY.value

                        opportunities.append(
                            OpportunityDraft(
                                title=f"{domain} Official Security Reporting Channel (security.txt)",
                                program_name=f"{domain} Responsible Disclosure",
                                official_url=parsed.get("Policy", [str(res.url)])[0] if parsed.get("Policy") else str(res.url),
                                program_operator=operator,
                                category=OpportunityCategory.SECURITY_TXT,
                                reward_type=reward_type,
                                reward_availability=False,
                                recognition_availability=bool(parsed.get("Acknowledgments")),
                                eligibility_requirements="Standard responsible disclosure guidelines specified in security.txt.",
                                scope_description=f"Authorized web assets for domain {domain}.",
                                accepted_categories=["Security Vulnerabilities", "Authentication Flaws", "Injection", "Configuration Defects"],
                                disclosure_requirements="Report security issues via verified contact directives before public disclosure.",
                                submission_procedure=f"Direct communication to: {', '.join(contacts)}",
                                contact_channel=primary_contact,
                                source_evidence={
                                    "source": "RFC 9116 security.txt",
                                    "source_url": str(res.url),
                                    "directives": parsed,
                                },
                                confidence_score=1.0,
                                is_verified=True,
                            )
                        )

                        # 2. Hall of Fame / Contributor Recognition (if Acknowledgments directive present)
                        acks = parsed.get("Acknowledgments", [])
                        if acks:
                            ack_url = acks[0]
                            opportunities.append(
                                OpportunityDraft(
                                    title=f"{domain} Security Hall of Fame / Contributor Recognition",
                                    program_name=f"{domain} Security Acknowledgments",
                                    official_url=ack_url,
                                    program_operator=operator,
                                    category=OpportunityCategory.HALL_OF_FAME,
                                    reward_type=OpportunityRewardType.RECOGNITION_ONLY,
                                    reward_availability=False,
                                    recognition_availability=True,
                                    eligibility_requirements="Valid and verified responsible vulnerability disclosures.",
                                    scope_description=f"Assets governed by {domain} security policy.",
                                    accepted_categories=["Validated Security Findings"],
                                    disclosure_requirements="Follow coordinated vulnerability disclosure process.",
                                    submission_procedure=f"Submit finding via {primary_contact} and request listing upon resolution.",
                                    contact_channel=primary_contact,
                                    source_evidence={
                                        "source": "Acknowledgments directive in security.txt",
                                        "source_url": str(res.url),
                                        "acknowledgments_url": ack_url,
                                    },
                                    confidence_score=0.95,
                                    is_verified=True,
                                )
                            )

                        # Found valid security.txt, stop checking secondary paths
                        break
            except Exception:
                continue

        return opportunities

    @staticmethod
    def parse_security_txt(content: str) -> Dict[str, List[str]]:
        """Parses RFC 9116 key-value directives from security.txt body."""
        directives: Dict[str, List[str]] = {}
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if ":" in line:
                key, val = line.split(":", 1)
                clean_key = key.strip()
                clean_val = val.strip()
                if clean_key not in directives:
                    directives[clean_key] = []
                directives[clean_key].append(clean_val)
        return directives

