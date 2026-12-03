"""Company Directory Service.

Manages company profiles, target-to-company linkages, classification, and contact directory.
Guarantees that public sources are used and unverified associations are flagged transparently.
"""
import logging
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from sqlalchemy import or_, func

from app.models.outreach import (
    CompanyProfile,
    CompanyContact,
    OutreachCampaign,
    OutreachReport,
    OutreachRecognitionRecord,
    OutreachRewardRecord,
)
from app.models.target import Target
from app.models.finding import Finding

logger = logging.getLogger("proofhuntx.company_directory")


class CompanyDirectoryService:
    """Core directory operations for companies responsible for investigated web assets."""

    VALID_CLASSIFICATIONS = {
        "BUG_BOUNTY_ORG": "Bug Bounty Organization",
        "PRIVATE_VDP": "Private Vulnerability Disclosure Program",
        "PUBLIC_VDP": "Public Vulnerability Disclosure Program",
        "GENERAL_BUSINESS": "General Business",
        "STARTUP": "Startup",
        "ECOMMERCE": "E-Commerce",
        "TECH_COMPANY": "Technology Company",
        "OTHER": "Other Organization",
    }

    @classmethod
    def get_or_create_company(
        cls,
        db: Session,
        name: str,
        domain: str,
        website_url: Optional[str] = None,
        industry: Optional[str] = None,
        country: Optional[str] = None,
        classification: str = "GENERAL_BUSINESS",
        is_verified: bool = False,
        verification_source: Optional[str] = None,
        description: Optional[str] = None,
    ) -> CompanyProfile:
        """Finds existing company by normalized domain or creates a new profile."""
        clean_domain = domain.strip().lower().replace("http://", "").replace("https://", "").split("/")[0]
        if clean_domain.startswith("www."):
            clean_domain = clean_domain[4:]

        company = db.query(CompanyProfile).filter(
            or_(
                CompanyProfile.domain == clean_domain,
                CompanyProfile.domain == f"www.{clean_domain}",
                CompanyProfile.name.ilike(name.strip()),
            )
        ).first()

        if company:
            return company

        valid_class = classification if classification in cls.VALID_CLASSIFICATIONS else "GENERAL_BUSINESS"
        company = CompanyProfile(
            name=name.strip(),
            domain=clean_domain,
            website_url=website_url or f"https://{clean_domain}",
            industry=industry or "General Technology & Services",
            country=country or "Global",
            classification=valid_class,
            is_verified=is_verified,
            verification_source=verification_source or "User Research Input",
            description=description,
            research_status="DISCOVERED",
        )
        db.add(company)
        db.commit()
        db.refresh(company)
        logger.info(f"Created company profile: {company.name} ({company.domain})")
        return company

    @classmethod
    def associate_target_to_company(
        cls, db: Session, target_id: str, company_id: str
    ) -> Target:
        """Associates an existing Target with a CompanyProfile."""
        target = db.query(Target).filter(Target.id == target_id).first()
        company = db.query(CompanyProfile).filter(CompanyProfile.id == company_id).first()
        if not target or not company:
            raise ValueError("Target or Company not found.")

        target.company_id = company.id
        db.commit()
        db.refresh(target)
        logger.info(f"Associated target {target.domain} to company {company.name}")
        return target

    @classmethod
    def auto_link_targets(cls, db: Session) -> int:
        """Scans targets without company_id and creates/associates company profiles."""
        targets = db.query(Target).filter(Target.company_id.is_(None)).all()
        linked_count = 0
        for t in targets:
            domain = t.domain.lower()
            name = t.organization or t.website_title or t.name or domain
            company = cls.get_or_create_company(
                db=db,
                name=name,
                domain=domain,
                website_url=t.url or f"https://{domain}",
                industry=t.category or "Technology",
                is_verified=False,
                verification_source="Target Domain Inference",
            )
            t.company_id = company.id
            linked_count += 1

        if linked_count > 0:
            db.commit()
            logger.info(f"Auto-linked {linked_count} targets to company profiles.")
        return linked_count

    @classmethod
    def list_companies(
        cls,
        db: Session,
        classification: Optional[str] = None,
        search: Optional[str] = None,
        skip: int = 0,
        limit: int = 50,
    ) -> Dict[str, Any]:
        """Lists company profiles with attached targets, finding counts, and contact stats."""
        # Ensure any unlinked targets have company profiles
        cls.auto_link_targets(db)

        query = db.query(CompanyProfile)
        if classification:
            query = query.filter(CompanyProfile.classification == classification)
        if search:
            s = f"%{search.strip()}%"
            query = query.filter(
                or_(
                    CompanyProfile.name.ilike(s),
                    CompanyProfile.domain.ilike(s),
                    CompanyProfile.industry.ilike(s),
                )
            )

        total = query.count()
        companies = query.order_by(CompanyProfile.name.asc()).offset(skip).limit(limit).all()

        results = []
        for c in companies:
            target_ids = [t.id for t in c.targets]
            finding_count = db.query(func.count(Finding.id)).filter(Finding.target_id.in_(target_ids)).scalar() if target_ids else 0
            results.append({
                "id": c.id,
                "name": c.name,
                "domain": c.domain,
                "website_url": c.website_url,
                "industry": c.industry,
                "country": c.country,
                "classification": c.classification,
                "classification_label": cls.VALID_CLASSIFICATIONS.get(c.classification, c.classification),
                "research_status": c.research_status,
                "is_verified": c.is_verified,
                "verification_source": c.verification_source,
                "last_verified_at": c.last_verified_at.isoformat() if c.last_verified_at else None,
                "targets_count": len(c.targets),
                "findings_count": finding_count,
                "contacts_count": len(c.contacts),
                "reports_sent_count": len(c.reports),
                "security_txt_url": c.security_txt_url,
                "security_policy_url": c.security_policy_url,
                "official_contact_url": c.official_contact_url,
                "bounty_platform_url": c.bounty_platform_url,
                "privacy_policy_url": c.privacy_policy_url,
                "accessibility_statement_url": c.accessibility_statement_url,
            })

        return {"total": total, "companies": results}

    @classmethod
    def get_company_details(cls, db: Session, company_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves comprehensive company profile including all related findings, targets, and history."""
        company = db.query(CompanyProfile).filter(CompanyProfile.id == company_id).first()
        if not company:
            return None

        target_ids = [t.id for t in company.targets]
        findings = db.query(Finding).filter(Finding.target_id.in_(target_ids)).all() if target_ids else []

        # Tally findings by audit type
        domain_counts = {}
        for f in findings:
            atype = (f.audit_type or "SECURITY").upper()
            domain_counts[atype] = domain_counts.get(atype, 0) + 1

        contacts = [
            {
                "id": ct.id,
                "name": ct.name,
                "email_or_url": ct.email_or_url,
                "department": ct.department,
                "contact_type": ct.contact_type,
                "source_url": ct.source_url,
                "verification_status": ct.verification_status,
                "confidence_level": ct.confidence_level,
                "disclosure_restrictions": ct.disclosure_restrictions,
                "is_primary": ct.is_primary,
                "last_verified_at": ct.last_verified_at.isoformat() if ct.last_verified_at else None,
            }
            for ct in company.contacts
        ]

        targets_data = [
            {
                "id": t.id,
                "name": t.name,
                "domain": t.domain,
                "url": t.url,
                "status": t.status,
                "priority": t.priority,
                "authorization_status": t.authorization_status,
            }
            for t in company.targets
        ]

        campaigns_data = [
            {
                "id": cp.id,
                "name": cp.name,
                "campaign_type": cp.campaign_type,
                "status": cp.status,
                "current_step": cp.current_step,
                "created_at": cp.created_at.isoformat() if cp.created_at else None,
            }
            for cp in company.campaigns
        ]

        reports_data = [
            {
                "id": r.id,
                "title": r.title,
                "report_type": r.report_type,
                "generated_at": r.generated_at.isoformat() if r.generated_at else None,
                "pdf_path": r.pdf_path,
                "html_path": r.html_path,
                "markdown_path": r.markdown_path,
            }
            for r in company.reports
        ]

        recognitions_data = [
            {
                "id": rc.id,
                "title": rc.title,
                "recognition_type": rc.recognition_type,
                "public_url": rc.public_url,
                "awarded_at": rc.awarded_at.isoformat() if rc.awarded_at else None,
                "notes": rc.notes,
            }
            for rc in company.recognitions
        ]

        rewards_data = [
            {
                "id": rw.id,
                "program_name": rw.program_name,
                "reward_status": rw.reward_status,
                "offered_amount": rw.offered_amount,
                "confirmed_amount_paid": rw.confirmed_amount_paid,
                "currency": rw.currency,
                "payment_date": rw.payment_date.isoformat() if rw.payment_date else None,
                "documentary_proof_reference": rw.documentary_proof_reference,
                "is_confirmed": rw.is_confirmed,
            }
            for rw in company.rewards
        ]

        return {
            "id": company.id,
            "name": company.name,
            "domain": company.domain,
            "website_url": company.website_url,
            "industry": company.industry,
            "country": company.country,
            "description": company.description,
            "classification": company.classification,
            "classification_label": cls.VALID_CLASSIFICATIONS.get(company.classification, company.classification),
            "research_status": company.research_status,
            "is_verified": company.is_verified,
            "verification_source": company.verification_source,
            "last_verified_at": company.last_verified_at.isoformat() if company.last_verified_at else None,
            "notes": company.notes,
            "official_contact_url": company.official_contact_url,
            "security_policy_url": company.security_policy_url,
            "security_txt_url": company.security_txt_url,
            "bounty_platform_url": company.bounty_platform_url,
            "privacy_policy_url": company.privacy_policy_url,
            "accessibility_statement_url": company.accessibility_statement_url,
            "targets": targets_data,
            "total_findings": len(findings),
            "findings_by_domain": domain_counts,
            "contacts": contacts,
            "campaigns": campaigns_data,
            "reports": reports_data,
            "recognitions": recognitions_data,
            "rewards": rewards_data,
        }

    @classmethod
    def add_contact(
        cls,
        db: Session,
        company_id: str,
        email_or_url: str,
        contact_type: str = "SECURITY_TEAM",
        name: Optional[str] = None,
        department: Optional[str] = None,
        source_url: Optional[str] = None,
        verification_status: str = "OFFICIALLY_VERIFIED",
        confidence_level: str = "HIGH",
        disclosure_restrictions: Optional[str] = None,
        is_primary: bool = False,
    ) -> CompanyContact:
        """Adds a verified contact to a company profile."""
        company = db.query(CompanyProfile).filter(CompanyProfile.id == company_id).first()
        if not company:
            raise ValueError(f"Company {company_id} not found.")

        contact = CompanyContact(
            company_id=company.id,
            email_or_url=email_or_url.strip(),
            contact_type=contact_type,
            name=name.strip() if name else None,
            department=department or "Security / Technical Operations",
            source_url=source_url,
            verification_status=verification_status,
            confidence_level=confidence_level,
            disclosure_restrictions=disclosure_restrictions,
            is_primary=is_primary,
            last_verified_at=datetime.now(timezone.utc),
        )
        db.add(contact)
        db.commit()
        db.refresh(contact)
        logger.info(f"Added contact {contact.email_or_url} to company {company.name}")
        return contact

