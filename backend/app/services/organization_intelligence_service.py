"""
ProofHunt X — Phase T: Organization Intelligence & Contact Discovery Service.
Discovers publicly designated organizational technical & security contacts through
RFC 9116 security.txt, official contact channels, and documented VDP policies.
Strictly adheres to ethical standards: Zero email guessing, zero personal scraping.
"""
import re
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models import Target, ContactChannel, DisclosurePolicy, Opportunity
from app.models.enums import ContactType, ProgramEligibilityClass

logger = logging.getLogger("proofhuntx.organization_intelligence")


class OrganizationIntelligenceService:
    """
    Synthesizes and catalogs official organization contact points for responsible vulnerability
    disclosure and technical coordination.
    """

    OFFICIAL_CONTACT_KEYWORDS = [
        "security@",
        "vulnerability@",
        "security-disclosure@",
        "disclosure@",
        "psirt@",
        "cert@",
        "privacy@",
        "grievance@",
        "compliance@",
    ]

    @classmethod
    def parse_security_txt(cls, content: str, base_url: Optional[str] = None) -> Dict[str, Any]:
        """
        Parses RFC 9116 security.txt content into structured directives.
        """
        contacts: List[Dict[str, str]] = []
        canonical_policy = None
        encryption = None
        acknowledgments = None
        preferred_languages = None
        canonical = None
        expires_str = None
        has_expired = False
        sla_days = 7

        now = datetime.now(timezone.utc)

        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            if ":" in line:
                key, val = line.split(":", 1)
                key = key.strip().lower()
                val = val.strip()

                if key == "contact":
                    contacts.append({
                        "destination": val,
                        "type": "EMAIL" if "@" in val and not val.startswith("http") else "URL",
                        "source": "RFC 9116 security.txt",
                        "category": "SECURITY_TXT",
                    })
                elif key == "policy":
                    canonical_policy = val
                elif key == "encryption":
                    encryption = val
                elif key == "acknowledgments":
                    acknowledgments = val
                elif key == "preferred-languages":
                    preferred_languages = val
                elif key == "canonical":
                    canonical = val
                elif key == "expires":
                    expires_str = val
                    try:
                        # Attempt RFC 3339 parsing
                        clean_exp = val.replace("Z", "+00:00")
                        exp_dt = datetime.fromisoformat(clean_exp)
                        if exp_dt.tzinfo is None:
                            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                        has_expired = now > exp_dt
                    except Exception:
                        pass

        return {
            "has_security_txt": len(contacts) > 0,
            "contacts": contacts,
            "policy_url": canonical_policy,
            "encryption_key_url": encryption,
            "acknowledgments_url": acknowledgments,
            "preferred_languages": preferred_languages,
            "canonical": canonical,
            "expires": expires_str,
            "has_expired": has_expired,
            "sla_days": sla_days,
        }


    @classmethod
    def discover_organization_contacts(
        cls,
        db: Session,
        target_id: str,
        security_txt_body: Optional[str] = None,
        contact_page_html: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Extracts verified public contacts and updates ContactChannel records.
        """
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        now = datetime.now(timezone.utc)
        discovered_channels: List[ContactChannel] = []

        # 1. Parse security.txt if provided
        if security_txt_body:
            sec_txt_data = cls.parse_security_txt(security_txt_body)
            for c in sec_txt_data["contacts"]:
                dest = c["destination"].replace("mailto:", "").strip()
                # Check if already registered
                existing = (
                    db.query(ContactChannel)
                    .filter(ContactChannel.target_id == target_id, ContactChannel.destination == dest)
                    .first()
                )
                if not existing:
                    channel = ContactChannel(
                        target_id=target_id,
                        contact_type=ContactType.EMAIL.value if "@" in dest else ContactType.WEB_FORM.value,
                        destination=dest,
                        pgp_key_url=sec_txt_data.get("encryption_key_url"),
                        is_primary=True,
                        source_url=f"https://{target.domain}/.well-known/security.txt",
                        is_verified=True,
                        verification_notes="Discovered via authentic RFC 9116 security.txt directive.",
                        last_verified_at=now,
                        notes=f"Official VDP Contact. SLA: {sec_txt_data.get('sla_days', 7)} days.",
                    )
                    db.add(channel)
                    discovered_channels.append(channel)

            # Update or create DisclosurePolicy
            policy = db.query(DisclosurePolicy).filter(DisclosurePolicy.target_id == target_id).first()
            if not policy:
                policy = DisclosurePolicy(
                    target_id=target_id,
                    security_txt_url=f"https://{target.domain}/.well-known/security.txt",
                    policy_url=sec_txt_data.get("policy_url"),
                    safe_harbor=True,
                    bounty_offered=False,
                    hall_of_fame=bool(sec_txt_data.get("acknowledgments_url")),
                    response_sla_days=sec_txt_data.get("sla_days", 7),
                )
                db.add(policy)
            else:
                policy.security_txt_url = f"https://{target.domain}/.well-known/security.txt"
                if sec_txt_data.get("policy_url"):
                    policy.policy_url = sec_txt_data["policy_url"]

        # 2. Extract public technical contacts from HTML contact page
        if contact_page_html:
            # Regex find mailto links matching security / official keywords
            mailto_matches = re.findall(r'mailto:([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,})', contact_page_html, re.IGNORECASE)
            for m in set(mailto_matches):
                m_lower = m.lower()
                # Only register official contact keywords (avoid personal individual staff emails)
                if any(kw in m_lower for kw in cls.OFFICIAL_CONTACT_KEYWORDS):
                    existing = (
                        db.query(ContactChannel)
                        .filter(ContactChannel.target_id == target_id, ContactChannel.destination == m)
                        .first()
                    )
                    if not existing:
                        channel = ContactChannel(
                            target_id=target_id,
                            contact_type=ContactType.EMAIL.value,
                            destination=m,
                            is_primary=False,
                            source_url=f"https://{target.domain}/contact",
                            is_verified=True,
                            verification_notes="Discovered on official website public contact page.",
                            last_verified_at=now,
                            notes="General official organizational support/compliance mailbox.",
                        )
                        db.add(channel)
                        discovered_channels.append(channel)

        db.commit()
        logger.info("Discovered and cataloged %d official contacts for target %s", len(discovered_channels), target.domain)
        return cls.get_organization_dossier(db, target_id)

    @classmethod
    def get_organization_dossier(cls, db: Session, target_id: str) -> Dict[str, Any]:
        """
        Retrieves the complete organizational profile and contact dossier.
        """
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        channels = (
            db.query(ContactChannel)
            .filter(ContactChannel.target_id == target_id)
            .all()
        )

        policy = (
            db.query(DisclosurePolicy)
            .filter(DisclosurePolicy.target_id == target_id)
            .first()
        )

        contact_items = [
            {
                "contact_id": c.id,
                "contact_type": c.contact_type,
                "destination": c.destination,
                "is_primary": c.is_primary,
                "is_verified": c.is_verified,
                "source_url": c.source_url,
                "verification_source": c.verification_notes or "Public Registry",
                "discovery_date": c.created_at,
                "reporting_instructions": c.notes,
                "pgp_key_url": c.pgp_key_url,
            }
            for c in channels
        ]

        return {
            "target_id": target.id,
            "organization_name": target.organization or target.name or target.domain,
            "domain": target.domain,
            "website_title": target.website_title,
            "category": target.category,
            "has_security_txt": bool(policy and policy.security_txt_url),
            "security_txt_url": policy.security_txt_url if policy else None,
            "has_vdp_policy": bool(policy and policy.policy_url),
            "policy_url": policy.policy_url if policy else None,
            "safe_harbor": policy.safe_harbor if policy else False,
            "bounty_offered": policy.bounty_offered if policy else False,
            "hall_of_fame": policy.hall_of_fame if policy else False,
            "response_sla_days": policy.response_sla_days if policy else 30,
            "contacts": contact_items,
            "verified_contacts_count": sum(1 for c in contact_items if c["is_verified"]),
            "total_contacts_count": len(contact_items),
        }

    @classmethod
    def get_or_build_dossier(cls, db: Session, target_id: str) -> Dict[str, Any]:
        """Alias for get_organization_dossier."""
        return cls.get_organization_dossier(db, target_id)

    @classmethod
    def discover_contacts(cls, db: Session, target_id: str) -> List[Any]:
        """Convenience method returning discovered contact items."""
        dossier = cls.discover_organization_contacts(db, target_id)
        return dossier.get("contacts", [])

    @classmethod
    def classify_program_eligibility(
        cls,
        *,
        bounty_offered: bool = False,
        is_private: bool = False,
        has_vdp_policy: bool = False,
        has_security_contact: bool = False,
        assessment_domain: str = "SECURITY_RESEARCH",
        commercial_prospect: bool = False,
    ) -> str:
        """
        Deterministic 6-tier Phase Y external organization engagement classification:
        - VDP with no monetary bounty
        - Public paid bounty program
        - Private bounty program
        - Coordinated disclosure without payment
        - Website quality assessment prospect
        - Unknown eligibility
        Strict separation: WEBSITE_QUALITY assessments never masquerade as paid bug bounties.
        """
        if commercial_prospect or (assessment_domain or "").upper() == "WEBSITE_QUALITY":
            return ProgramEligibilityClass.WEBSITE_QUALITY_PROSPECT.value
        if is_private and bounty_offered:
            return ProgramEligibilityClass.PRIVATE_BOUNTY_PROGRAM.value
        if bounty_offered:
            return ProgramEligibilityClass.PUBLIC_PAID_BOUNTY.value
        if has_vdp_policy:
            return ProgramEligibilityClass.VDP_NO_MONETARY_BOUNTY.value
        if has_security_contact:
            return ProgramEligibilityClass.COORDINATED_DISCLOSURE_NO_PAYMENT.value
        return ProgramEligibilityClass.UNKNOWN_ELIGIBILITY.value

    @classmethod
    def build_engagement_profile(cls, db: Session, target_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """
        Upserts verified external organization engagement metadata (permitted/excluded categories,
        safe-harbor terms, reporting instructions, and strict security vs commercial classification).
        """
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        now = datetime.now(timezone.utc)
        domain_cls = (payload.get("assessment_domain") or "SECURITY_RESEARCH").upper()
        bounty_offered = bool(payload.get("bounty_offered", False))
        is_private = bool(payload.get("is_private", False))
        has_vdp_policy = bool(payload.get("policy_url") or payload.get("has_vdp_policy"))
        has_contact = bool(payload.get("contact_channel") or payload.get("security_txt_url"))
        eligibility_class = payload.get("program_eligibility_class") or cls.classify_program_eligibility(
            bounty_offered=bounty_offered,
            is_private=is_private,
            has_vdp_policy=has_vdp_policy,
            has_security_contact=has_contact,
            assessment_domain=domain_cls,
            commercial_prospect=(domain_cls == "WEBSITE_QUALITY"),
        )

        import json
        permitted_cats = payload.get("permitted_vuln_categories") or []
        excluded_cats = payload.get("excluded_vuln_categories") or []
        opp = Opportunity(
            target_id=target_id,
            title=payload.get("program_name") or f"{target.name} External Engagement Program",
            program_name=payload.get("program_name") or target.organization or target.name,
            official_url=payload.get("policy_url") or payload.get("official_url"),
            program_operator=payload.get("program_operator") or "Direct",
            category=(
                "WEBSITE_QUALITY_PROPOSAL" if domain_cls == "WEBSITE_QUALITY" else "RESPONSIBLE_DISCLOSURE"
            ),
            reward_type="MONETARY" if bounty_offered else ("RECOGNITION_ONLY" if payload.get("hall_of_fame") else "UNPAID_DISCLOSURE"),
            reward_availability=bounty_offered,
            estimated_reward_min=float(payload.get("estimated_reward_min") or 0.0),
            estimated_reward_max=float(payload.get("estimated_reward_max") or 0.0),
            recognition_availability=bool(payload.get("hall_of_fame", False)),
            scope_description=payload.get("scope_description"),
            permitted_vuln_categories=json.dumps(permitted_cats) if isinstance(permitted_cats, list) else str(permitted_cats),
            excluded_vuln_categories=json.dumps(excluded_cats) if isinstance(excluded_cats, list) else str(excluded_cats),
            safe_harbor_summary=payload.get("safe_harbor_summary"),
            reporting_instructions=payload.get("reporting_instructions"),
            contact_channel=payload.get("contact_channel"),
            program_eligibility_class=eligibility_class,
            policy_verified_date=now if payload.get("is_verified", True) else None,
            last_verified_at=now if payload.get("is_verified", True) else None,
            is_verified=bool(payload.get("is_verified", True)),
        )
        db.add(opp)
        db.commit()
        db.refresh(opp)
        return {
            "opportunity_id": opp.id,
            "target_id": target_id,
            "program_name": opp.program_name,
            "assessment_domain": domain_cls,
            "program_eligibility_class": opp.program_eligibility_class,
            "reward_availability": opp.reward_availability,
            "recognition_availability": opp.recognition_availability,
            "safe_harbor_summary": opp.safe_harbor_summary,
            "permitted_vuln_categories": permitted_cats,
            "excluded_vuln_categories": excluded_cats,
            "reporting_instructions": opp.reporting_instructions,
            "contact_channel": opp.contact_channel,
            "policy_verified_date": opp.policy_verified_date.isoformat() if opp.policy_verified_date else None,
        }

