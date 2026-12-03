"""
Controlled Laboratory Execution Service (Workstream A).
Manages lab server health checks, isolated Lab Target configuration,
deterministic EXP-... experiment tracking, and single-fixture multi-engine runs
exclusively within data/proofhuntx_lab.db.
"""
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from app.models import Target, ContactChannel, DisclosurePolicy, Investigation, AuditJob, Finding
from app.models.enums import (
    AuditType,
    AuditJobStatus,
    InvestigationStatus,
    AuthorizationStatus,
    OperatorApprovalStatus,
    TargetStatus,
)
from app.automation.functional_audit import FunctionalAuditEngine, FunctionalAuditConfig
from app.automation.security_audit import SecurityAuditEngine, SecurityAuditConfig
from app.automation.seo_audit import SEOAuditEngine, SEOAuditConfig
from app.automation.performance_audit import PerformanceAuditEngine, PerformanceAuditConfig
from app.automation.accessibility_audit import AccessibilityAuditEngine, AccessibilityAuditConfig
from app.automation.ui_ux_audit import UIUXAuditEngine, UIUXAuditConfig
from app.automation.content_quality_audit import ContentQualityAuditEngine, ContentQualityAuditConfig
from app.automation.misinformation_audit import MisinformationAuditEngine, MisinformationAuditConfig
from app.automation.mobile_compatibility_audit import MobileCompatibilityAuditEngine, MobileCompatibilityAuditConfig
from app.automation.tech_intelligence_audit import TechIntelligenceAuditEngine, TechIntelligenceAuditConfig
from app.automation.privacy_transparency_audit import PrivacyTransparencyAuditEngine, PrivacyTransparencyAuditConfig
from app.automation.business_quality_audit import BusinessQualityAuditEngine, BusinessQualityAuditConfig

from app.lab.lab_database import LabExperiment
from app.lab.ground_truth import LAB_FIXTURES, ALL_12_ENGINES, get_fixture_by_path
from app.services.canonical_finding_service import CanonicalFindingService
from app.config import settings


DEFAULT_LAB_BASE_URL = "http://127.0.0.1:8765"


class LabService:
    """Service layer isolating Controlled Laboratory runs from production data."""

    @staticmethod
    def ensure_lab_evidence_dirs() -> Path:
        root = Path(getattr(settings, "LAB_EVIDENCE_DIR", "data/lab_evidence"))
        root.mkdir(parents=True, exist_ok=True)
        (root / "screenshots").mkdir(parents=True, exist_ok=True)
        return root

    @staticmethod
    async def check_server_status(base_url: str = DEFAULT_LAB_BASE_URL) -> Dict[str, Any]:
        """Pings /compliant and /exposed-files on the controlled lab server to confirm live availability."""
        clean_base = base_url.rstrip("/")
        checked_at = datetime.now(timezone.utc).isoformat()
        try:
            async with httpx.AsyncClient(timeout=3.0, follow_redirects=False) as client:
                t0 = time.perf_counter()
                resp = await client.get(f"{clean_base}/compliant")
                latency_ms = int((time.perf_counter() - t0) * 1000)
                exp_resp = await client.get(f"{clean_base}/exposed-files")
                online = resp.status_code == 200 and exp_resp.status_code == 200
                return {
                    "online": online,
                    "base_url": clean_base,
                    "compliant_status": resp.status_code,
                    "exposed_files_status": exp_resp.status_code,
                    "latency_ms": latency_ms,
                    "fixture_count": len(LAB_FIXTURES),
                    "checked_at": checked_at,
                }
        except Exception as e:
            return {
                "online": False,
                "base_url": clean_base,
                "compliant_status": None,
                "exposed_files_status": None,
                "latency_ms": None,
                "fixture_count": len(LAB_FIXTURES),
                "error": str(e),
                "checked_at": checked_at,
            }

    @staticmethod
    def get_or_create_lab_target(lab_db: Session, base_url: str = DEFAULT_LAB_BASE_URL) -> Target:
        """
        Ensures the dedicated Authorized Laboratory Target exists inside data/proofhuntx_lab.db
        (strictly isolated from data/proofhuntx.db).
        """
        parsed = urlparse(base_url)
        domain = parsed.hostname or "127.0.0.1"
        clean_base = base_url.rstrip("/")
        target = (
            lab_db.query(Target)
            .filter((Target.url == clean_base) | (Target.domain == domain))
            .first()
        )
        if target:
            if target.domain != domain or target.url != clean_base:
                target.domain = domain
                target.url = clean_base
                lab_db.commit()
                lab_db.refresh(target)
            return target

        target = Target(
            name="ProofHunt X Controlled Demonstration Laboratory",
            domain=domain,
            url=base_url.rstrip("/"),
            category="Controlled Research Laboratory",
            description="Authorized local-only controlled HTTP fixture laboratory (127.0.0.1:8765) for ground-truth benchmarking.",
            status=TargetStatus.ACTIVE.value,
            scope_type="IN_SCOPE",
            authorization_status=AuthorizationStatus.AUTHORIZED_OWNED.value,
            operator_approval_status=OperatorApprovalStatus.APPROVED.value,
            scope_rules=json.dumps({
                "authorization_reference": "LOCAL_OWNER_SELF_AUTHORIZED_LAB_V2_1",
                "authorized_for_testing": True,
                "consent_verified": True,
            }),
            in_scope_paths="\n".join(f["path"] for f in LAB_FIXTURES),
            out_of_scope_paths="/production-excluded\n/external-third-party",
            allowed_ports="8765",
            permitted_methods=json.dumps([
                "PASSIVE_INSPECTION",
                "SAFE_HTTP_PROBING",
                "PLAYWRIGHT_RENDER",
                "ACTIVE_SCAN",
            ]),
            prohibited_actions=json.dumps([
                "NO_DENIAL_OF_SERVICE",
                "NO_EXTERNAL_PIVOT",
            ]),
            rate_limit_per_min=600,
            authorized_from=datetime(2026, 1, 1, tzinfo=timezone.utc),
            authorized_until=datetime(2099, 12, 31, tzinfo=timezone.utc),
            operator_notes="Self-owned local research lab authorized for active and browser testing.",
            human_approved_by="operator-local-lab",
            human_approved_at=datetime.now(timezone.utc),
            written_authorization_ref="LOCAL_OWNER_SELF_AUTHORIZED_LAB_V2_2",
            emergency_stop_contact="local-operator@127.0.0.1",
            default_engagement_class="SECURITY_RESEARCH",
            authorization_checklist_json=json.dumps({
                "scope_verified": True,
                "vdp_safe_harbor_checked": True,
                "rate_limit_confirmed": True,
                "excluded_paths_reviewed": True,
                "non_destructive_pledge": True,
                "reporting_channel_verified": True,
                "emergency_stop_defined": True,
            }),
            metadata_json=json.dumps({"environment": "CONTROLLED_LAB", "isolated_db": True, "authorized_for_testing": True}),
        )
        lab_db.add(target)
        lab_db.flush()
        lab_db.add(
            ContactChannel(
                target_id=target.id,
                contact_type="EMAIL",
                destination="security@proofhuntx.local",
                is_primary=True,
                is_verified=True,
                source_url=f"{base_url.rstrip('/')}/.well-known/security.txt",
                verification_notes="Controlled local lab verified RFC 9116 contact.",
            )
        )
        lab_db.add(
            DisclosurePolicy(
                target_id=target.id,
                policy_url=f"{base_url.rstrip('/')}/compliant/policy",
                security_txt_url=f"{base_url.rstrip('/')}/.well-known/security.txt",
                safe_harbor=True,
                guidelines="Controlled local research laboratory benchmark target.",
            )
        )
        lab_db.commit()
        lab_db.refresh(target)
        return target

    @staticmethod
    def generate_experiment_id() -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        short = uuid.uuid4().hex[:6].upper()
        return f"EXP-{stamp}-{short}"

    @classmethod
    async def execute_single_engine_on_fixture(
        cls,
        lab_db: Session,
        target: Target,
        investigation_id: str,
        fixture_url: str,
        eng_name: str,
        enable_active_security: bool = True,
    ) -> Dict[str, Any]:
        """Runs a single real engine against a live lab fixture URL in isolated lab_db."""
        audit_job = AuditJob(
            investigation_id=investigation_id,
            audit_type=eng_name,
            status=AuditJobStatus.RUNNING.value,
            started_at=datetime.now(timezone.utc),
            progress_percent=10,
        )
        lab_db.add(audit_job)
        lab_db.flush()

        t0 = time.perf_counter()
        result: Dict[str, Any] = {}

        if eng_name == AuditType.FUNCTIONAL.value:
            cfg = FunctionalAuditConfig(
                target_url=fixture_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                max_depth=0,
                max_pages=1,
                rate_limit_delay=0.0,
                respect_robots_txt=False,
                check_playwright=False,
                check_responsive=False,
                allow_private_ips=True,
            )
            result = await FunctionalAuditEngine(lab_db, cfg).execute()

        elif eng_name == AuditType.SECURITY.value:
            cfg = SecurityAuditConfig(
                target_url=fixture_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                is_authorized=enable_active_security,
                allow_active_scanning=enable_active_security,
                allow_private_ips=True,
                use_playwright=False,
            )
            result = await SecurityAuditEngine(lab_db, cfg).execute()

        elif eng_name == AuditType.SEO.value:
            cfg = SEOAuditConfig(
                target_url=fixture_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=True,
            )
            result = await SEOAuditEngine(lab_db, cfg).execute()

        elif eng_name == AuditType.PERFORMANCE.value:
            cfg = PerformanceAuditConfig(
                target_url=fixture_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=True,
            )
            result = await PerformanceAuditEngine(lab_db, cfg).execute()

        elif eng_name == AuditType.ACCESSIBILITY.value:
            cfg = AccessibilityAuditConfig(
                target_url=fixture_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                max_depth=0,
                max_pages=1,
                allow_private_ips=True,
            )
            result = await AccessibilityAuditEngine(lab_db, cfg).execute()

        elif eng_name == AuditType.UI_UX.value:
            cfg = UIUXAuditConfig(
                target_url=fixture_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=True,
                check_playwright=False,
            )
            result = await UIUXAuditEngine(lab_db, cfg).execute()

        elif eng_name == AuditType.CONTENT_QUALITY.value:
            cfg = ContentQualityAuditConfig(
                target_url=fixture_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=True,
            )
            result = await ContentQualityAuditEngine(lab_db, cfg).execute()

        elif eng_name == AuditType.MISINFORMATION.value:
            cfg = MisinformationAuditConfig(
                target_url=fixture_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=True,
            )
            result = await MisinformationAuditEngine(lab_db, cfg).execute()

        elif eng_name == AuditType.MOBILE_COMPATIBILITY.value:
            cfg = MobileCompatibilityAuditConfig(
                target_url=fixture_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=True,
            )
            result = await MobileCompatibilityAuditEngine(lab_db, cfg).execute()

        elif eng_name == AuditType.TECH_INTELLIGENCE.value:
            cfg = TechIntelligenceAuditConfig(
                target_url=fixture_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=True,
            )
            result = await TechIntelligenceAuditEngine(lab_db, cfg).execute()

        elif eng_name == AuditType.PRIVACY_TRANSPARENCY.value:
            cfg = PrivacyTransparencyAuditConfig(
                target_url=fixture_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=True,
            )
            result = await PrivacyTransparencyAuditEngine(lab_db, cfg).execute()

        elif eng_name == AuditType.BUSINESS_QUALITY.value:
            cfg = BusinessQualityAuditConfig(
                target_url=fixture_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=True,
            )
            result = await BusinessQualityAuditEngine(lab_db, cfg).execute()

        else:
            raise ValueError(f"Unsupported engine name: {eng_name}")

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        findings = (
            lab_db.query(Finding)
            .filter(Finding.audit_job_id == audit_job.id)
            .all()
        )
        return {
            "engine": eng_name,
            "audit_job_id": audit_job.id,
            "duration_ms": duration_ms,
            "findings_count": len(findings),
            "findings": findings,
            "raw_result": result,
        }

    @classmethod
    async def capture_and_register_screenshot(
        cls,
        lab_db: Session,
        target: Target,
        fixture_url: str,
        findings: List[Finding],
        fixture_name: str,
    ) -> Optional[Dict[str, Any]]:
        """
        Captures a real Playwright Chromium full-page PNG screenshot of the lab fixture
        and links it physically into `finding_evidence` (`PHYSICAL_SCREENSHOT`).
        """
        import asyncio as _asyncio
        from pathlib import Path as _Path
        from app.models.finding import FindingEvidence
        from app.models.enums import EvidenceClass
        from app.services.browser_rendering_service import BrowserRenderingService

        render_res = await _asyncio.to_thread(
            BrowserRenderingService.render_page,
            url=fixture_url,
            target_domain=target.domain,
            timeout_ms=12000,
            capture_screenshot=True,
            allow_private_lab=True,
        )
        ss_path = render_res.get("screenshot_path")
        ss_sha = render_res.get("screenshot_sha256")
        if not ss_path or not ss_sha or not _Path(ss_path).exists():
            return None

        png_val = render_res.get("png_validation") or {}
        f_size = _Path(ss_path).stat().st_size
        linked_finding_id = findings[0].id if findings else None
        ev = FindingEvidence(
            finding_id=linked_finding_id,
            target_id=target.id,
            evidence_type="FULLPAGE_SCREENSHOT",
            evidence_class=EvidenceClass.PHYSICAL_SCREENSHOT.value,
            file_path=ss_path,
            file_size_bytes=f_size,
            content_type="image/png",
            sha256_hash=ss_sha,
            integrity_status="VERIFIED",
            captured_url=fixture_url,
            captured_at=datetime.now(timezone.utc),
            provenance_json=json.dumps({
                "source_mode": "CONTROLLED_LAB_PLAYWRIGHT",
                "fixture_name": fixture_name,
                "viewport": render_res.get("viewport_label"),
                "png_valid": png_val.get("valid", True),
                "width": png_val.get("width"),
                "height": png_val.get("height"),
            }),
            artifact_readable=bool(png_val.get("valid", True) and f_size > 0),
            is_metadata_stub=False,
            caption=f"Playwright Lab Full-Page Screenshot ({fixture_name})",
        )
        lab_db.add(ev)
        lab_db.commit()
        lab_db.refresh(ev)
        return {
            "evidence_id": ev.id,
            "finding_id": linked_finding_id,
            "file_path": ss_path,
            "file_size_bytes": f_size,
            "sha256_hash": ss_sha,
            "png_validation": png_val,
        }

    @classmethod
    async def run_experiment(
        cls,
        lab_db: Session,
        fixture_path: str,
        engines: Optional[List[str]] = None,
        enable_active_security: bool = True,
        base_url: str = DEFAULT_LAB_BASE_URL,
        notes: Optional[str] = None,
        capture_screenshot: bool = False,
    ) -> Dict[str, Any]:
        """Executes an isolated controlled lab experiment and records EXP-... tracking ID."""
        cls.ensure_lab_evidence_dirs()
        fixture = get_fixture_by_path(fixture_path)
        target = cls.get_or_create_lab_target(lab_db, base_url=base_url)

        chosen_engines = [e.upper() for e in (engines or fixture["applicable_engines"])]
        tracking_id = cls.generate_experiment_id()
        fixture_url = f"{base_url.rstrip('/')}{fixture['path']}"

        inv = Investigation(
            target_id=target.id,
            name=f"{tracking_id}: {fixture['name']}",
            status=InvestigationStatus.RUNNING.value,
            started_at=datetime.now(timezone.utc),
        )
        lab_db.add(inv)
        lab_db.commit()
        lab_db.refresh(inv)

        t_start = time.perf_counter()
        all_findings: List[Finding] = []
        engine_breakdown: List[Dict[str, Any]] = []

        for eng_name in chosen_engines:
            exec_res = await cls.execute_single_engine_on_fixture(
                lab_db=lab_db,
                target=target,
                investigation_id=inv.id,
                fixture_url=fixture_url,
                eng_name=eng_name,
                enable_active_security=enable_active_security,
            )
            all_findings.extend(exec_res["findings"])
            engine_breakdown.append({
                "engine": eng_name,
                "duration_ms": exec_res["duration_ms"],
                "findings_count": exec_res["findings_count"],
                "titles": [f.title for f in exec_res["findings"]],
            })

        total_duration_ms = max(1, int((time.perf_counter() - t_start) * 1000))
        screenshot_artifact: Optional[Dict[str, Any]] = None
        if capture_screenshot:
            try:
                screenshot_artifact = await cls.capture_and_register_screenshot(
                    lab_db=lab_db,
                    target=target,
                    fixture_url=fixture_url,
                    findings=all_findings,
                    fixture_name=fixture["name"],
                )
            except Exception as ss_ex:
                screenshot_artifact = {"error": str(ss_ex)}

        inv.status = InvestigationStatus.COMPLETED.value
        inv.completed_at = datetime.now(timezone.utc)
        inv.summary = f"Lab experiment {tracking_id} executed {len(chosen_engines)} engine(s) on {fixture['path']} ({len(all_findings)} raw observations)."

        # Canonical deduplicated count for this experiment's findings
        unique_keys = {CanonicalFindingService.build_canonical_key(f.title or "") for f in all_findings}

        exp = LabExperiment(
            tracking_id=tracking_id,
            fixture_path=fixture["path"],
            fixture_name=fixture["name"],
            target_url=fixture_url,
            lab_target_id=target.id,
            investigation_id=inv.id,
            engines_executed=json.dumps(chosen_engines),
            enable_active_security=enable_active_security,
            status="COMPLETED",
            raw_findings_count=len(all_findings),
            canonical_defects_count=len(unique_keys),
            duration_ms=total_duration_ms,
            notes=notes,
            results_summary_json=json.dumps(engine_breakdown, indent=2),
        )
        lab_db.add(exp)
        lab_db.commit()
        lab_db.refresh(exp)

        return {
            "id": exp.id,
            "tracking_id": exp.tracking_id,
            "fixture_path": exp.fixture_path,
            "fixture_name": exp.fixture_name,
            "target_url": exp.target_url,
            "investigation_id": inv.id,
            "engines_executed": chosen_engines,
            "raw_findings_count": exp.raw_findings_count,
            "canonical_defects_count": exp.canonical_defects_count,
            "duration_ms": exp.duration_ms,
            "screenshot_artifact": screenshot_artifact,
            "engine_breakdown": engine_breakdown,
            "findings": [
                {
                    "id": f.id,
                    "audit_type": f.audit_type,
                    "category": f.category,
                    "severity": f.severity,
                    "title": f.title,
                    "description": f.description,
                    "affected_url": f.affected_url,
                }
                for f in all_findings
            ],
            "created_at": exp.created_at.isoformat() if exp.created_at else None,
        }
