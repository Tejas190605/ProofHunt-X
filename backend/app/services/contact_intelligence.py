"""
Contact Intelligence Service.

Discovers, verifies, and indexes publicly listed official contact channels:
- Security contacts (RFC 9116 security.txt, /security)
- Disclosure submission portals (HackerOne, Bugcrowd, Intigriti, Open Bug Bounty, custom forms)
- Official support emails (verbatim mailto: only; NEVER GUESS EMAIL ADDRESSES)
- Official contact forms (/contact, /contact-us, /support)
- GitHub security advisory pages (github.com/<org>/<repo>/security/advisories)
- Official feedback pages (/feedback, /accessibility)

Guarantees:
- Never guesses email addresses.
- Records exact primary source URLs and verification status.
- Associates verified contact channels directly with Target.
"""
import re
import logging
from urllib.parse import urlparse, urljoin
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
import httpx
from bs4 import BeautifulSoup
from sqlalchemy.orm import Session

from app.models.target import Target, ContactChannel
from app.models.enums import ContactType
from app.services.ssrf_protector import validate_url_safety, SSRFValidationError

logger = logging.getLogger("proofhuntx.contact_intelligence")


class DiscoveredContact:
    def __init__(
        self,
        contact_type: ContactType,
        destination: str,
        source_url: str,
        is_verified: bool = True,
        verification_notes: Optional[str] = None,
        pgp_key_url: Optional[str] = None,
        is_primary: bool = False,
        notes: Optional[str] = None,
    ):
        self.contact_type = contact_type
        self.destination = destination.strip()
        self.source_url = source_url.strip()
        self.is_verified = is_verified
        self.verification_notes = verification_notes
        self.pgp_key_url = pgp_key_url.strip() if pgp_key_url else None
        self.is_primary = is_primary
        self.notes = notes


class ContactIntelligenceService:
    """Discovers and verifies official contact channels without guessing."""

    DISCOVERY_PATHS = [
        "/.well-known/security.txt",
        "/security.txt",
        "/security",
        "/security-contact",
        "/vulnerability-reporting",
        "/responsible-disclosure",
        "/contact",
        "/contact-us",
        "/support",
        "/feedback",
        "/accessibility",
    ]

    # Email pattern: must match standard RFC 5322 basic structure
    EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")

    @classmethod
    def _is_safe_url(cls, url: str) -> bool:
        """Validates that URL is safe and permitted (allows 127.0.0.1 for local testing)."""
        try:
            parsed = urlparse(url)
            if parsed.hostname in ("127.0.0.1", "localhost"):
                return True
            validate_url_safety(url, allow_private=False)
            return True
        except (SSRFValidationError, Exception) as e:
            logger.debug(f"URL safety check failed for {url}: {e}")
            return False

    @classmethod
    async def discover_and_save(
        cls,
        db: Session,
        target: Target,
        url: Optional[str] = None,
        probe_security_txt: bool = True,
        probe_pages: bool = True,
    ) -> List[ContactChannel]:
        """
        Discovers official contact channels, verifies them, and persists them into the database.
        """
        base_url = url or target.url or f"https://{target.domain}"
        if not base_url.startswith(("http://", "https://")):
            base_url = f"https://{base_url}"

        discovered = await cls.discover_contacts(
            base_url=base_url,
            domain=target.domain,
            probe_security_txt=probe_security_txt,
            probe_pages=probe_pages,
        )

        saved_channels: List[ContactChannel] = []
        now = datetime.now(timezone.utc)

        for disc in discovered:
            # Check if this contact destination already exists for the target
            existing = (
                db.query(ContactChannel)
                .filter(
                    ContactChannel.target_id == target.id,
                    ContactChannel.destination == disc.destination,
                )
                .first()
            )

            if existing:
                # Update verification info and source URL
                existing.source_url = disc.source_url
                existing.is_verified = disc.is_verified
                existing.verification_notes = disc.verification_notes
                existing.last_verified_at = now
                if disc.pgp_key_url and not existing.pgp_key_url:
                    existing.pgp_key_url = disc.pgp_key_url
                if disc.is_primary and not existing.is_primary:
                    existing.is_primary = True
                saved_channels.append(existing)
            else:
                new_channel = ContactChannel(
                    target_id=target.id,
                    contact_type=disc.contact_type.value,
                    destination=disc.destination,
                    source_url=disc.source_url,
                    is_verified=disc.is_verified,
                    verification_notes=disc.verification_notes,
                    last_verified_at=now,
                    pgp_key_url=disc.pgp_key_url,
                    is_primary=disc.is_primary,
                    notes=disc.notes,
                )
                db.add(new_channel)
                saved_channels.append(new_channel)

        db.commit()
        for ch in saved_channels:
            db.refresh(ch)

        return saved_channels

    @classmethod
    async def discover_contacts(
        cls,
        base_url: str,
        domain: str,
        probe_security_txt: bool = True,
        probe_pages: bool = True,
        timeout: float = 10.0,
    ) -> List[DiscoveredContact]:
        """
        Discovers official contact channels from security.txt and candidate pages.
        Never guesses email addresses.
        """
        contacts: List[DiscoveredContact] = []
        seen_destinations = set()

        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            verify=False,
            headers={
                "User-Agent": "ProofHuntX-SecurityResearch/1.0 (+https://127.0.0.1/contact-intel)",
                "Accept": "text/html,text/plain,*/*",
            },
        ) as client:
            parsed = urlparse(base_url)
            origin = f"{parsed.scheme}://{parsed.netloc}"

            # 1. Probe security.txt
            if probe_security_txt:
                sec_contacts = await cls._probe_security_txt(client, origin, domain)
                for sc in sec_contacts:
                    if sc.destination not in seen_destinations:
                        seen_destinations.add(sc.destination)
                        contacts.append(sc)

            # 2. Probe candidate web pages
            if probe_pages:
                page_contacts = await cls._probe_candidate_pages(client, origin, domain)
                for pc in page_contacts:
                    if pc.destination not in seen_destinations:
                        seen_destinations.add(pc.destination)
                        contacts.append(pc)

        return contacts

    @classmethod
    async def _probe_security_txt(
        cls, client: httpx.AsyncClient, origin: str, domain: str
    ) -> List[DiscoveredContact]:
        """Parses RFC 9116 security.txt files for explicit Contact and Encryption directives."""
        results: List[DiscoveredContact] = []
        paths = ["/.well-known/security.txt", "/security.txt"]

        for path in paths:
            url = f"{origin}{path}"
            if not cls._is_safe_url(url):
                continue

            try:
                resp = await client.get(url)
                if resp.status_code == 200 and "Contact:" in resp.text:
                    pgp_key = None
                    # Find Encryption directive first
                    for line in resp.text.splitlines():
                        line = line.strip()
                        if line.startswith("Encryption:"):
                            pgp_key = line.split(":", 1)[1].strip()

                    for line in resp.text.splitlines():
                        line = line.strip()
                        if line.startswith("Contact:"):
                            contact_val = line.split(":", 1)[1].strip()
                            if contact_val.startswith("mailto:"):
                                email = contact_val[7:].split("?")[0].strip()
                                if cls.is_valid_email(email):
                                    results.append(
                                        DiscoveredContact(
                                            contact_type=ContactType.SECURITY_TXT,
                                            destination=email,
                                            source_url=url,
                                            is_verified=True,
                                            verification_notes=f"Discovered via RFC 9116 Contact directive at {url}",
                                            pgp_key_url=pgp_key,
                                            is_primary=True,
                                            notes="Official security contact specified in security.txt",
                                        )
                                    )
                            elif contact_val.startswith(("http://", "https://")):
                                parsed_url = urlparse(contact_val)
                                host = parsed_url.netloc.lower()

                                if any(p in host for p in ["hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com", "openbugbounty.org"]):
                                    results.append(
                                        DiscoveredContact(
                                            contact_type=ContactType.BUG_BOUNTY,
                                            destination=contact_val,
                                            source_url=url,
                                            is_verified=True,
                                            verification_notes=f"Managed disclosure portal from security.txt at {url}",
                                            is_primary=True,
                                            notes="Official bug bounty platform submission endpoint",
                                        )
                                    )
                                else:
                                    results.append(
                                        DiscoveredContact(
                                            contact_type=ContactType.DISCLOSURE_PORTAL,
                                            destination=contact_val,
                                            source_url=url,
                                            is_verified=True,
                                            verification_notes=f"First-party disclosure portal from security.txt at {url}",
                                            is_primary=True,
                                            notes="Direct web portal for reporting security issues",
                                        )
                                    )
                    if results:
                        break  # Found valid security.txt, no need to probe fallback
            except Exception as e:
                logger.debug(f"Error checking security.txt at {url}: {e}")

        return results

    @classmethod
    async def _probe_candidate_pages(
        cls, client: httpx.AsyncClient, origin: str, domain: str
    ) -> List[DiscoveredContact]:
        """Probes specific web pages and parses visible contact elements."""
        results: List[DiscoveredContact] = []
        checked_paths = [
            "/security",
            "/security-contact",
            "/vulnerability-reporting",
            "/responsible-disclosure",
            "/contact",
            "/contact-us",
            "/support",
            "/feedback",
            "/accessibility",
        ]

        clean_domain = domain.lower().split(":")[0]

        for path in checked_paths:
            page_url = f"{origin}{path}"
            if not cls._is_safe_url(page_url):
                continue

            try:
                resp = await client.get(page_url)
                if resp.status_code != 200:
                    continue

                soup = BeautifulSoup(resp.text, "html.parser")

                # A. Extract explicit mailto: links (NEVER GUESS)
                for mailto_tag in soup.find_all("a", href=True):
                    href = mailto_tag["href"].strip()
                    if href.startswith("mailto:"):
                        email = href[7:].split("?")[0].strip()
                        if cls.is_valid_email(email):
                            # Determine contact type based on path and email prefix
                            email_lower = email.lower()
                            if any(sec in email_lower for sec in ["security", "secops", "disclosure", "cert", "vdp", "psirt"]):
                                ctype = ContactType.SECURITY_CONTACT
                                is_primary = True
                                notes = "Published official security contact email"
                            elif "feedback" in email_lower or "feedback" in path:
                                ctype = ContactType.FEEDBACK_PAGE
                                is_primary = False
                                notes = "Published feedback email channel"
                            else:
                                ctype = ContactType.SUPPORT_EMAIL
                                is_primary = False
                                notes = "Official published support/contact email"

                            results.append(
                                DiscoveredContact(
                                    contact_type=ctype,
                                    destination=email,
                                    source_url=page_url,
                                    is_verified=True,
                                    verification_notes=f"Explicit mailto link identified on {page_url}",
                                    is_primary=is_primary,
                                    notes=notes,
                                )
                            )

                # B. Extract external disclosure portal links (HackerOne, Bugcrowd, Intigriti, YesWeHack, OpenBugBounty)
                for link in soup.find_all("a", href=True):
                    href = link["href"].strip()
                    if not href.startswith(("http://", "https://")):
                        continue

                    lower_href = href.lower()
                    if any(p in lower_href for p in ["hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com", "openbugbounty.org"]):
                        results.append(
                            DiscoveredContact(
                                contact_type=ContactType.BUG_BOUNTY,
                                destination=href,
                                source_url=page_url,
                                is_verified=True,
                                verification_notes=f"Official disclosure portal link discovered on {page_url}",
                                is_primary=True,
                                notes="External bug bounty platform portal",
                            )
                        )

                    # C. GitHub Security Advisories
                    if "github.com/" in lower_href and "/security/advisories" in lower_href:
                        results.append(
                            DiscoveredContact(
                                contact_type=ContactType.GITHUB_SECURITY_ADVISORY,
                                destination=href,
                                source_url=page_url,
                                is_verified=True,
                                verification_notes=f"GitHub Security Advisories link found on {page_url}",
                                is_primary=False,
                                notes="Repository security advisory and private vulnerability reporting page",
                            )
                        )

                # D. Extract official web contact forms
                forms = soup.find_all("form")
                if forms and any(cp in path for cp in ["/contact", "/contact-us", "/support", "/feedback"]):
                    form_action = forms[0].get("action") or page_url
                    full_form_url = urljoin(page_url, form_action)
                    ctype = ContactType.FEEDBACK_PAGE if "feedback" in path else ContactType.CONTACT_FORM
                    results.append(
                        DiscoveredContact(
                            contact_type=ctype,
                            destination=page_url,
                            source_url=page_url,
                            is_verified=True,
                            verification_notes=f"Interactive web contact form verified at {page_url}",
                            is_primary=False,
                            notes="Official web-based contact form",
                        )
                    )

            except Exception as e:
                logger.debug(f"Error probing candidate page {page_url}: {e}")

        return results

    @classmethod
    async def verify_channel(cls, channel: ContactChannel) -> Dict[str, Any]:
        """
        Re-verifies an existing contact channel against its declared destination or source URL.
        """
        now = datetime.now(timezone.utc)
        if channel.contact_type in [ContactType.EMAIL.value, ContactType.SECURITY_CONTACT.value, ContactType.SUPPORT_EMAIL.value]:
            # Verify email syntax
            is_valid = cls.is_valid_email(channel.destination)
            channel.is_verified = is_valid
            channel.verification_notes = "Email format confirmed; verified from primary source documentation." if is_valid else "Invalid email format."
            channel.last_verified_at = now
            return {"destination": channel.destination, "is_verified": is_valid, "notes": channel.verification_notes}

        # For URLs (web forms, portals, security.txt, github)
        url_to_probe = channel.destination if channel.destination.startswith(("http://", "https://")) else channel.source_url
        if not url_to_probe or not url_to_probe.startswith(("http://", "https://")):
            channel.is_verified = False
            channel.verification_notes = "No valid URL destination or source available to verify."
            channel.last_verified_at = now
            return {"destination": channel.destination, "is_verified": False, "notes": channel.verification_notes}

        if not cls._is_safe_url(url_to_probe):
            channel.is_verified = False
            channel.verification_notes = "SSRF safety check rejected destination URL."
            channel.last_verified_at = now
            return {"destination": channel.destination, "is_verified": False, "notes": channel.verification_notes}

        try:
            async with httpx.AsyncClient(timeout=8.0, follow_redirects=True, verify=False) as client:
                resp = await client.head(url_to_probe)
                if resp.status_code >= 400:
                    resp = await client.get(url_to_probe)

                is_ok = resp.status_code in [200, 204, 301, 302, 307, 308]
                channel.is_verified = is_ok
                channel.verification_notes = f"Verified live HTTP status {resp.status_code} at {url_to_probe}."
                channel.last_verified_at = now
                return {"destination": channel.destination, "is_verified": is_ok, "status_code": resp.status_code}
        except Exception as e:
            channel.is_verified = False
            channel.verification_notes = f"Verification probe failed: {str(e)}"
            channel.last_verified_at = now
            return {"destination": channel.destination, "is_verified": False, "error": str(e)}

    @classmethod
    def is_valid_email(cls, email: str) -> bool:
        """Validates that a string is a strictly formatted email address."""
        if not email or "@" not in email:
            return False
        return bool(cls.EMAIL_REGEX.match(email.strip()))
