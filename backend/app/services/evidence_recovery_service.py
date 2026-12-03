"""
ProofHunt X — Phase Y Workstream B: Legacy Evidence Vault Recovery & 7-Tier Forensic Audit.
Evaluates every FindingEvidence row across:
  VERIFIED_ARTIFACT, METADATA_ONLY, MISSING_FILE, CORRUPTED_FILE,
  HASH_MISMATCH, REDACTION_REQUIRED, RECOVERY_POSSIBLE.
Attempts non-destructive recovery from backups/ and data/backups/ without ever
fabricating placeholder evidence.
"""
import hashlib
import os
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Finding, FindingEvidence, EvidenceRecoveryLog
from app.models.enums import EvidenceClassification, EvidenceIntegrityStatus
from app.services.evidence_intelligence_service import SensitiveDataRedactor
from app.services.evidence_vault import EvidenceVaultService


class EvidenceRecoveryService:
    """Forensic classifier and non-destructive recovery coordinator for FindingEvidence."""

    ALL_CLASSES = [c.value for c in EvidenceClassification]

    @staticmethod
    def _is_stub_payload(ev: FindingEvidence) -> bool:
        if getattr(ev, "is_metadata_stub", False):
            return True
        payload = ev.payload_data or ""
        if not payload and not ev.file_path:
            return True
        if "DOM Snapshot Capture at" in payload:
            return True
        # Telemetry-only small JSON stubs without screenshot/body sample
        if (
            not ev.file_path
            and ev.evidence_type in ("DOM", "SCREENSHOT", "SCANNER_OUTPUT")
            and len(payload) < 160
            and '"detection_method"' in payload
            and '"response_body_sample"' not in payload
        ):
            return True
        return False

    @classmethod
    def build_backup_index(cls, project_root: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
        """
        Indexes candidate physical files and SQLite backup blobs under backups/,
        data/backups/, data/evidence/, and data/evidence_quarantine/ by SHA-256.
        """
        root = project_root or Path(__file__).resolve().parents[3]
        index: Dict[str, Dict[str, Any]] = {}

        scan_dirs = [
            root / "backups",
            root / "data" / "backups",
            root / "data" / "evidence",
            root / "data" / "evidence_quarantine",
        ]
        for sdir in scan_dirs:
            if not sdir.exists():
                continue
            for fp in sdir.rglob("*"):
                if not fp.is_file():
                    continue
                if fp.suffix.lower() == ".db":
                    try:
                        con = sqlite3.connect(str(fp))
                        cur = con.cursor()
                        cols = {r[1] for r in cur.execute("PRAGMA table_info(finding_evidence)").fetchall()}
                        if "sha256_hash" in cols:
                            rows = cur.execute(
                                "SELECT id, file_path, sha256_hash, length(payload_data) FROM finding_evidence WHERE sha256_hash IS NOT NULL"
                            ).fetchall()
                            for eid, ep, eh, plen in rows:
                                if eh and ((ep and Path(ep).exists()) or (plen and plen > 0)):
                                    index.setdefault(eh, {
                                        "source_type": "backup_sqlite",
                                        "source_path": str(fp),
                                        "backup_evidence_id": eid,
                                        "backup_file_path": ep,
                                        "payload_len": plen or 0,
                                    })
                        con.close()
                    except Exception:
                        pass
                else:
                    try:
                        digest = hashlib.sha256(fp.read_bytes()).hexdigest()
                        index.setdefault(digest, {
                            "source_type": "backup_file",
                            "source_path": str(fp),
                            "size_bytes": fp.stat().st_size,
                        })
                    except Exception:
                        pass
        return index

    @classmethod
    def classify_evidence_row(
        cls,
        ev: FindingEvidence,
        backup_index: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Classifies one FindingEvidence record accurately into the 7 Phase Y categories."""
        b_idx = backup_index or {}
        payload = ev.payload_data or ""
        secret_hits = SensitiveDataRedactor.scan_for_secrets(payload) if payload else []

        # 1. File-backed artifact evaluation
        if ev.file_path:
            p = Path(ev.file_path)
            if not p.exists() or not p.is_file():
                match = b_idx.get(ev.sha256_hash or "")
                classification = (
                    EvidenceClassification.RECOVERY_POSSIBLE.value
                    if match
                    else EvidenceClassification.MISSING_FILE.value
                )
                return {
                    "evidence_id": ev.id,
                    "finding_id": ev.finding_id,
                    "target_id": ev.target_id,
                    "evidence_type": ev.evidence_type,
                    "evidence_classification": classification,
                    "recoverable": bool(match),
                    "recovery_source": match["source_path"] if match else None,
                    "contains_sensitive_data": bool(secret_hits),
                    "sensitive_patterns": secret_hits,
                    "reason": (
                        f"File missing on disk ({ev.file_path}); matching hash found in {match['source_path']}."
                        if match
                        else f"Physical artifact missing on disk ({ev.file_path}); no backup file with matching hash."
                    ),
                }

            # File exists on disk — validate bytes, PNG headers, and SHA-256
            raw = p.read_bytes()
            actual_hash = hashlib.sha256(raw).hexdigest()
            if p.suffix.lower() == ".png":
                png_info = EvidenceVaultService.validate_png_artifact(str(p))
                if not png_info.get("valid"):
                    match = b_idx.get(ev.sha256_hash or "")
                    return {
                        "evidence_id": ev.id,
                        "finding_id": ev.finding_id,
                        "target_id": ev.target_id,
                        "evidence_type": ev.evidence_type,
                        "evidence_classification": (
                            EvidenceClassification.RECOVERY_POSSIBLE.value
                            if match
                            else EvidenceClassification.CORRUPTED_FILE.value
                        ),
                        "recoverable": bool(match),
                        "recovery_source": match["source_path"] if match else None,
                        "contains_sensitive_data": bool(secret_hits),
                        "sensitive_patterns": secret_hits,
                        "reason": png_info.get("reason", "Invalid/stub PNG binary"),
                    }

            if ev.sha256_hash and actual_hash != ev.sha256_hash:
                match = b_idx.get(ev.sha256_hash)
                return {
                    "evidence_id": ev.id,
                    "finding_id": ev.finding_id,
                    "target_id": ev.target_id,
                    "evidence_type": ev.evidence_type,
                    "evidence_classification": (
                        EvidenceClassification.RECOVERY_POSSIBLE.value
                        if match
                        else EvidenceClassification.HASH_MISMATCH.value
                    ),
                    "recoverable": bool(match),
                    "recovery_source": match["source_path"] if match else None,
                    "contains_sensitive_data": bool(secret_hits),
                    "sensitive_patterns": secret_hits,
                    "reason": f"On-disk SHA-256 ({actual_hash[:12]}) disagrees with recorded hash ({ev.sha256_hash[:12]}).",
                }

            if secret_hits and not getattr(ev, "redacted_before_export", False):
                return {
                    "evidence_id": ev.id,
                    "finding_id": ev.finding_id,
                    "target_id": ev.target_id,
                    "evidence_type": ev.evidence_type,
                    "evidence_classification": EvidenceClassification.REDACTION_REQUIRED.value,
                    "recoverable": False,
                    "recovery_source": None,
                    "contains_sensitive_data": True,
                    "sensitive_patterns": secret_hits,
                    "reason": f"Artifact intact on disk, but payload contains sensitive data patterns ({len(secret_hits)} hit(s)).",
                }

            return {
                "evidence_id": ev.id,
                "finding_id": ev.finding_id,
                "target_id": ev.target_id,
                "evidence_type": ev.evidence_type,
                "evidence_classification": EvidenceClassification.VERIFIED_ARTIFACT.value,
                "recoverable": False,
                "recovery_source": None,
                "contains_sensitive_data": False,
                "sensitive_patterns": [],
                "reason": "Physical artifact present on disk, readable, and SHA-256 verified.",
            }

        # 2. Database-only payload evaluation
        if not payload:
            match = b_idx.get(ev.sha256_hash or "")
            return {
                "evidence_id": ev.id,
                "finding_id": ev.finding_id,
                "target_id": ev.target_id,
                "evidence_type": ev.evidence_type,
                "evidence_classification": (
                    EvidenceClassification.RECOVERY_POSSIBLE.value
                    if match
                    else EvidenceClassification.MISSING_FILE.value
                ),
                "recoverable": bool(match),
                "recovery_source": match["source_path"] if match else None,
                "contains_sensitive_data": False,
                "sensitive_patterns": [],
                "reason": "No file_path and empty payload_data.",
            }

        actual_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        if ev.sha256_hash and actual_hash != ev.sha256_hash:
            return {
                "evidence_id": ev.id,
                "finding_id": ev.finding_id,
                "target_id": ev.target_id,
                "evidence_type": ev.evidence_type,
                "evidence_classification": EvidenceClassification.HASH_MISMATCH.value,
                "recoverable": False,
                "recovery_source": None,
                "contains_sensitive_data": bool(secret_hits),
                "sensitive_patterns": secret_hits,
                "reason": f"DB payload SHA-256 ({actual_hash[:12]}) differs from stored hash ({ev.sha256_hash[:12]}).",
            }

        if secret_hits and not getattr(ev, "redacted_before_export", False):
            return {
                "evidence_id": ev.id,
                "finding_id": ev.finding_id,
                "target_id": ev.target_id,
                "evidence_type": ev.evidence_type,
                "evidence_classification": EvidenceClassification.REDACTION_REQUIRED.value,
                "recoverable": False,
                "recovery_source": None,
                "contains_sensitive_data": True,
                "sensitive_patterns": secret_hits,
                "reason": f"Inline DB payload contains unredacted secret/PII pattern(s): {', '.join(h['rule'] for h in secret_hits)}.",
            }

        if cls._is_stub_payload(ev):
            return {
                "evidence_id": ev.id,
                "finding_id": ev.finding_id,
                "target_id": ev.target_id,
                "evidence_type": ev.evidence_type,
                "evidence_classification": EvidenceClassification.METADATA_ONLY.value,
                "recoverable": False,
                "recovery_source": None,
                "contains_sensitive_data": False,
                "sensitive_patterns": [],
                "reason": "Database metadata/selector stub only; requires fresh Playwright PNG/HTTP capture for external submission.",
            }

        return {
            "evidence_id": ev.id,
            "finding_id": ev.finding_id,
            "target_id": ev.target_id,
            "evidence_type": ev.evidence_type,
            "evidence_classification": EvidenceClassification.VERIFIED_ARTIFACT.value,
            "recoverable": False,
            "recovery_source": None,
            "contains_sensitive_data": False,
            "sensitive_patterns": [],
            "reason": "Substantive inline HTTP/DOM evidence payload intact with matching SHA-256 hash.",
        }

    @classmethod
    def run_forensic_audit(
        cls,
        db: Session,
        persist_classifications: bool = False,
        project_root: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """Executes full 7-tier forensic audit across all vault rows without faking missing files."""
        backup_index = cls.build_backup_index(project_root=project_root)
        items = db.query(FindingEvidence).all()
        counts = {c: 0 for c in cls.ALL_CLASSES}
        recoverable_items = []
        redaction_required_items = []
        classified_rows = []
        now = datetime.now(timezone.utc)

        for ev in items:
            res = cls.classify_evidence_row(ev, backup_index=backup_index)
            c = res["evidence_classification"]
            counts[c] = counts.get(c, 0) + 1
            if res["recoverable"]:
                recoverable_items.append(res)
            if c == EvidenceClassification.REDACTION_REQUIRED.value:
                redaction_required_items.append(res)
            classified_rows.append(res)

            if persist_classifications:
                ev.evidence_classification = c
                ev.contains_sensitive_data = bool(res["contains_sensitive_data"])
                db.add(
                    EvidenceRecoveryLog(
                        evidence_id=ev.id,
                        target_id=ev.target_id,
                        evidence_classification=c,
                        action="FORENSIC_AUDIT",
                        source_path=res.get("recovery_source"),
                        expected_sha256=ev.sha256_hash,
                        success=True,
                        notes=res["reason"],
                        recorded_at=now,
                    )
                )

        if persist_classifications:
            db.commit()

        # Evaluate findings lacking substantive visual/HTTP evidence
        findings_needing = cls.get_findings_needing_evidence(db)

        return {
            "total_records": len(items),
            "classification_breakdown": counts,
            "backup_index_entries": len(backup_index),
            "recoverable_count": len(recoverable_items),
            "redaction_required_count": len(redaction_required_items),
            "findings_needing_new_evidence_count": len(findings_needing),
            "recoverable_items": recoverable_items[:50],
            "redaction_required_items": redaction_required_items[:50],
            "audited_at": now.isoformat(),
        }

    @classmethod
    def recover_evidence_item(
        cls,
        db: Session,
        evidence_id: str,
        project_root: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """Restores a missing/corrupted disk artifact strictly from a matching backup SHA-256 file."""
        ev = db.query(FindingEvidence).filter(FindingEvidence.id == evidence_id).first()
        if not ev:
            raise ValueError(f"Evidence {evidence_id} not found.")

        now = datetime.now(timezone.utc)
        backup_index = cls.build_backup_index(project_root=project_root)
        match = backup_index.get(ev.sha256_hash or "")

        if not match or match["source_type"] != "backup_file":
            status_class = cls.classify_evidence_row(ev, backup_index=backup_index)["evidence_classification"]
            db.add(
                EvidenceRecoveryLog(
                    evidence_id=ev.id,
                    target_id=ev.target_id,
                    evidence_classification=status_class,
                    action="RECOVERY_UNAVAILABLE",
                    expected_sha256=ev.sha256_hash,
                    success=False,
                    notes="No matching binary artifact with verified SHA-256 found in backups or quarantine.",
                    recorded_at=now,
                )
            )
            ev.evidence_classification = status_class
            ev.recovery_status = "UNRECOVERABLE"
            db.commit()
            return {
                "recovered": False,
                "evidence_id": ev.id,
                "evidence_classification": status_class,
                "message": "No genuine matching backup artifact found; left unrecovered cleanly.",
            }

        src = Path(match["source_path"])
        dest_dir = Path(settings.EVIDENCE_DIR) / (ev.target_id or "recovered") / "recovered"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / src.name
        shutil.copy2(src, dest)
        raw = dest.read_bytes()
        rec_hash = hashlib.sha256(raw).hexdigest()

        ev.file_path = str(dest)
        ev.file_size_bytes = len(raw)
        ev.is_missing = False
        ev.integrity_status = (
            EvidenceIntegrityStatus.INTACT.value
            if rec_hash == ev.sha256_hash
            else EvidenceIntegrityStatus.CORRUPTED.value
        )
        ev.evidence_classification = (
            EvidenceClassification.VERIFIED_ARTIFACT.value
            if rec_hash == ev.sha256_hash
            else EvidenceClassification.HASH_MISMATCH.value
        )
        ev.recovery_source_path = str(src)
        ev.recovery_status = "RECOVERED"
        ev.last_verified_at = now

        db.add(
            EvidenceRecoveryLog(
                evidence_id=ev.id,
                target_id=ev.target_id,
                evidence_classification=ev.evidence_classification,
                action="RECOVERED_FROM_BACKUP",
                source_path=str(src),
                expected_sha256=ev.sha256_hash,
                recovered_sha256=rec_hash,
                recovered_bytes=len(raw),
                success=(rec_hash == ev.sha256_hash),
                notes=f"Restored verified artifact from {src} to {dest}.",
                recorded_at=now,
            )
        )
        db.commit()
        db.refresh(ev)
        return {
            "recovered": True,
            "evidence_id": ev.id,
            "source_path": str(src),
            "restored_path": str(dest),
            "sha256": rec_hash,
            "evidence_classification": ev.evidence_classification,
        }

    @classmethod
    def get_findings_needing_evidence(cls, db: Session, limit: int = 100) -> List[Dict[str, Any]]:
        """Lists findings that lack any substantive verified screenshot/HTTP artifact."""
        findings = db.query(Finding).order_by(Finding.created_at.desc()).limit(limit).all()
        needs = []
        for f in findings:
            evs = f.evidence or []
            has_real_artifact = any(
                not cls._is_stub_payload(e)
                and (
                    (e.file_path and Path(e.file_path).exists())
                    or (e.payload_data and len(e.payload_data) >= 160)
                )
                for e in evs
            )
            if not has_real_artifact:
                needs.append({
                    "finding_id": f.id,
                    "target_id": f.target_id,
                    "title": f.title,
                    "severity": f.severity,
                    "audit_type": f.audit_type,
                    "affected_url": f.affected_url,
                    "attached_evidence_count": len(evs),
                    "reason": "No substantive PNG screenshot or full HTTP capture attached (metadata stubs or empty).",
                })
        return needs

