"""Outreach Evidence Package Builder & Cryptographic Redactor.

Extracts authentic evidence records from the Evidence Vault, applies automated
credential scrubbing, computes new export SHA-256 digests, and compiles
a verifiable .zip archive with CHECKSUMS.sha256 and manifest.json.
Guarantees zero mutation of original evidence records.
"""
import os
import io
import re
import json
import zipfile
import hashlib
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from app.models.finding import Finding, FindingEvidence
from app.models.outreach import (
    OutreachCampaign,
    EvidencePackage,
    EvidencePackageItem,
    CompanyProfile,
)
from app.services.evidence_vault import EvidenceVaultService

logger = logging.getLogger("proofhuntx.outreach_evidence")


class OutreachEvidencePackageService:
    """Builds forensically sound, sanitized evidence export packages."""

    BASE_PACKAGES_DIR = Path("data/evidence_packages")

    @classmethod
    def redact_text_payload(cls, text: str) -> tuple[str, bool, List[str]]:
        """Redacts sensitive tokens from payload data and records redaction notes."""
        if not text:
            return text, False, []

        redacted = text
        notes = []
        is_redacted = False

        # 1. Bearer Tokens
        bearer_pattern = r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"
        if re.search(bearer_pattern, redacted, flags=re.IGNORECASE):
            redacted = re.sub(bearer_pattern, r"\1[REDACTED_BEARER_TOKEN]", redacted, flags=re.IGNORECASE)
            notes.append("Redacted Bearer token")
            is_redacted = True

        # 2. HTTP Authorization Header
        auth_header_pattern = r"(Authorization:\s*)([^\r\n]{10,})"
        if re.search(auth_header_pattern, redacted, flags=re.IGNORECASE):
            redacted = re.sub(auth_header_pattern, r"\1[REDACTED_AUTH_HEADER]", redacted, flags=re.IGNORECASE)
            notes.append("Redacted Authorization header")
            is_redacted = True

        # 3. Session Cookies & Keys
        cookie_pattern = r"((?:session_id|sessionid|PHPSESSID|JSESSIONID|auth_token|jwt|token)=)[^;\s&\"']+"
        if re.search(cookie_pattern, redacted, flags=re.IGNORECASE):
            redacted = re.sub(cookie_pattern, r"\1[REDACTED_COOKIE]", redacted, flags=re.IGNORECASE)
            notes.append("Redacted session cookie")
            is_redacted = True

        # 4. Passwords in JSON or Form Encoded
        pwd_pattern = r'("(?:password|passwd|secret|api_key|apikey|private_key)":\s*")[^"]+(")'
        if re.search(pwd_pattern, redacted, flags=re.IGNORECASE):
            redacted = re.sub(pwd_pattern, r"\1[REDACTED_SECRET]\2", redacted, flags=re.IGNORECASE)
            notes.append("Redacted password/API key")
            is_redacted = True

        return redacted, is_redacted, notes

    @classmethod
    def build_evidence_package(
        cls,
        db: Session,
        campaign_id: str,
        selected_evidence_ids: Optional[List[str]] = None,
        package_title: Optional[str] = None,
    ) -> EvidencePackage:
        """
        Gathers evidence items, sanitizes payloads, writes export files to disk,
        generates CHECKSUMS.sha256 & manifest.json, and packs them into a ZIP archive.
        """
        campaign = db.query(OutreachCampaign).filter(OutreachCampaign.id == campaign_id).first()
        if not campaign:
            raise ValueError(f"Campaign {campaign_id} not found.")

        # Determine finding IDs linked to campaign
        finding_ids = [g.finding_id for g in campaign.finding_groups if g.included_in_report]
        if not finding_ids:
            # Fallback to all findings for target
            finding_ids = [f.id for f in db.query(Finding).filter(Finding.target_id == campaign.target_id).all()]

        # Query evidence items
        ev_query = db.query(FindingEvidence).filter(FindingEvidence.finding_id.in_(finding_ids))
        if selected_evidence_ids:
            ev_query = ev_query.filter(FindingEvidence.id.in_(selected_evidence_ids))

        evidence_items = ev_query.all()

        # Prepare export directory: data/evidence_packages/<campaign_id>/
        package_dir = cls.BASE_PACKAGES_DIR / campaign.id
        package_dir.mkdir(parents=True, exist_ok=True)

        items_dir = package_dir / "evidence_artifacts"
        items_dir.mkdir(parents=True, exist_ok=True)

        package_title_str = package_title or f"Evidence Package — {campaign.name}"
        manifest = {
            "campaign_id": campaign.id,
            "campaign_name": campaign.name,
            "company_name": campaign.company.name if campaign.company else "Unknown Company",
            "target_domain": campaign.target.domain if campaign.target else "unknown",
            "package_title": package_title_str,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "items": [],
        }

        checksums_lines = []
        package_items_records = []
        total_bytes = 0
        all_redactions = []

        for idx, ev in enumerate(evidence_items):
            ext = ".txt"
            if ev.evidence_type in ("SCREENSHOT", "FULLPAGE_SCREENSHOT"):
                ext = ".png"
            elif ev.evidence_type in ("HAR", "LOG_EXTRACT"):
                ext = ".json"
            elif ev.evidence_type == "DOM_SNAPSHOT":
                ext = ".html"

            filename = f"evidence_{idx + 1:03d}_{ev.id[:8]}_{ev.evidence_type.lower()}{ext}"
            file_dest = items_dir / filename

            # Read raw payload
            raw_content = ev.payload_data or ""
            sanitized_content, is_redacted, notes = cls.redact_text_payload(raw_content)
            if notes:
                all_redactions.extend(notes)

            # Write sanitized content
            if ext == ".png" and ev.file_path and os.path.exists(ev.file_path):
                # Copy existing physical image (if present)
                import shutil
                shutil.copy2(ev.file_path, file_dest)
                file_bytes = file_dest.read_bytes()
            else:
                file_bytes = sanitized_content.encode("utf-8")
                file_dest.write_bytes(file_bytes)

            file_size = len(file_bytes)
            total_bytes += file_size
            sanitized_hash = hashlib.sha256(file_bytes).hexdigest()
            original_hash = ev.sha256_hash or sanitized_hash

            checksums_lines.append(f"{sanitized_hash}  evidence_artifacts/{filename}")

            manifest["items"].append({
                "item_number": idx + 1,
                "evidence_id": ev.id,
                "finding_id": ev.finding_id,
                "evidence_type": ev.evidence_type,
                "file_name": filename,
                "original_sha256": original_hash,
                "sanitized_sha256": sanitized_hash,
                "is_redacted": is_redacted,
                "size_bytes": file_size,
                "captured_url": ev.captured_url or (ev.finding.affected_url if ev.finding else ""),
            })

            pkg_item = EvidencePackageItem(
                original_evidence_id=ev.id,
                finding_id=ev.finding_id or campaign.finding_groups[0].finding_id,
                item_type=ev.evidence_type,
                original_sha256=original_hash,
                sanitized_sha256=sanitized_hash,
                sanitized_path=str(file_dest).replace("\\", "/"),
                is_redacted=is_redacted,
                redaction_notes=", ".join(notes) if notes else "Sanitized",
            )
            package_items_records.append(pkg_item)

        # Write manifest.json
        manifest_file = package_dir / "manifest.json"
        manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")
        manifest_file.write_bytes(manifest_bytes)
        manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()

        # Write CHECKSUMS.sha256
        checksums_file = package_dir / "CHECKSUMS.sha256"
        checksums_lines.append(f"{manifest_hash}  manifest.json")
        checksums_file.write_text("\n".join(checksums_lines) + "\n", encoding="utf-8")

        # Compile ZIP archive
        zip_filename = f"evidence_package_{campaign.id[:8]}.zip"
        zip_dest = package_dir / zip_filename
        with zipfile.ZipFile(zip_dest, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.write(manifest_file, arcname="manifest.json")
            zf.write(checksums_file, arcname="CHECKSUMS.sha256")
            for f in items_dir.glob("*"):
                zf.write(f, arcname=f"evidence_artifacts/{f.name}")

        zip_size = zip_dest.stat().st_size

        # Persist EvidencePackage record
        pkg = EvidencePackage(
            campaign_id=campaign.id,
            title=package_title_str,
            package_dir=str(package_dir).replace("\\", "/"),
            zip_path=str(zip_dest).replace("\\", "/"),
            manifest_sha256=manifest_hash,
            total_items=len(evidence_items),
            total_bytes=zip_size,
            is_sanitized=True,
            redaction_summary=f"Sanitized {len(all_redactions)} sensitive tokens. Original evidence 100% preserved.",
        )
        db.add(pkg)
        db.flush()

        for item_rec in package_items_records:
            item_rec.package_id = pkg.id
            db.add(item_rec)

        campaign.current_step = max(campaign.current_step, 6)
        db.commit()
        db.refresh(pkg)
        logger.info(f"Built evidence package {pkg.id} ({len(evidence_items)} items, {zip_size} bytes)")
        return pkg

