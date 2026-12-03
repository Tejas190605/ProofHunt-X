"""
Security Audit Engine Orchestrator.

Coordinates authorization validation, passive detectors, active detectors (if authorized),
secret scanning, dependency scanning, Playwright runtime inspection, and persistence.
"""
import json
import logging
from datetime import datetime, timezone
from urllib.parse import urlparse
from typing import Dict, Any, List, Optional
import httpx
from sqlalchemy.orm import Session

from app.models import (
    Target,
    Investigation,
    AuditJob,
    Finding,
    FindingEvidence,
    ActivityHistory,
    AuditType,
    AuditJobStatus,
    InvestigationStatus,
    FindingStatus,
    ActivityAction,
)
from app.automation.security_audit.models import (
    SecurityAuditConfig,
    SecurityFindingDraft,
    AuthorizationLevel,
)
from app.automation.security_audit.authorization import TargetAuthorizationManager
from app.automation.security_audit.passive_detectors import PassiveSecurityAnalyzer
from app.automation.security_audit.active_detectors import ActiveSecurityAnalyzer
from app.automation.security_audit.secret_scanner import SecretScanner
from app.automation.security_audit.dependency_analyzer import DependencyAnalyzer
from app.automation.security_audit.playwright_inspector import PlaywrightSecurityInspector
from app.automation.security_audit.zap_adapter import ZapAdapter

logger = logging.getLogger("proofhuntx.security_audit")


class SecurityAuditEngine:
    """Main orchestrator for Security Audit execution."""

    def __init__(self, db: Session, config: SecurityAuditConfig):
        self.db = db
        self.config = config

    async def execute(self) -> Dict[str, Any]:
        """Executes complete security audit workflow."""
        now_utc = datetime.now(timezone.utc)

        # 1. Resolve Target and Audit Job
        target = self.db.query(Target).filter(Target.id == self.config.target_id).first()
        target_domain = target.domain if target else urlparse(self.config.target_url).hostname or "target.local"
        scope_type = target.scope_type if target else "IN_SCOPE"
        scope_rules = target.scope_rules if target else None

        audit_job = None
        if self.config.audit_job_id:
            audit_job = self.db.query(AuditJob).filter(AuditJob.id == self.config.audit_job_id).first()
        if audit_job:
            audit_job.status = AuditJobStatus.RUNNING.value
            audit_job.started_at = now_utc
            audit_job.progress_percent = 10
            self.db.commit()

        # 2. Scope & Target Authorization Verification
        auth_mgr = TargetAuthorizationManager(
            target_domain=target_domain,
            scope_type=scope_type,
            scope_rules=scope_rules,
        )
        auth_level, auth_reason = auth_mgr.evaluate_authorization(self.config)
        logger.info(f"Target authorization evaluated: {auth_level.value} - {auth_reason}")

        finding_drafts: List[SecurityFindingDraft] = []

        if auth_level == AuthorizationLevel.UNVERIFIED:
            # Out of scope or unverified
            if audit_job:
                audit_job.status = AuditJobStatus.FAILED.value
                audit_job.completed_at = now_utc
                audit_job.error_log = auth_reason
                self.db.commit()
            return {
                "success": False,
                "error": auth_reason,
                "findings_count": 0,
                "authorization_level": auth_level.value,
            }

        # 3. HTTP Request & Passive Analysis
        headers = {}
        html_content = ""
        cookies: List[str] = []

        try:
            async with httpx.AsyncClient(
                verify=False,
                follow_redirects=True,
                timeout=10.0,
                headers={"User-Agent": "ProofHuntX-SecurityScanner/1.0"},
            ) as client:
                res = await client.get(self.config.target_url)
                headers = dict(res.headers)
                html_content = res.text
                cookies = res.headers.get_list("set-cookie")

                # Module 1: Security Headers
                if self.config.check_headers:
                    h_findings = PassiveSecurityAnalyzer.analyze_security_headers(self.config.target_url, headers)
                    finding_drafts.extend(h_findings)

                # Module 3: Cookies
                if self.config.check_cookies and cookies:
                    c_findings = PassiveSecurityAnalyzer.analyze_cookie_security(self.config.target_url, cookies)
                    finding_drafts.extend(c_findings)

                # Module 5: Mixed Content (Static)
                if self.config.check_mixed_content:
                    mc_findings = PassiveSecurityAnalyzer.detect_mixed_content(self.config.target_url, html_content)
                    finding_drafts.extend(mc_findings)

                # Module 6: Outdated Components
                if self.config.check_outdated_components:
                    comp_findings = PassiveSecurityAnalyzer.detect_outdated_components(self.config.target_url, html_content, headers)
                    finding_drafts.extend(comp_findings)

                # Module 7: Source Maps
                if self.config.check_source_maps:
                    sm_findings = PassiveSecurityAnalyzer.detect_source_map_exposure(self.config.target_url, html_content)
                    finding_drafts.extend(sm_findings)

                # Module 9: Secrets in HTML
                if self.config.check_secrets:
                    sec_findings = SecretScanner.scan_content(self.config.target_url, html_content, source_label="Initial HTML")
                    finding_drafts.extend(sec_findings)

                # 4. Authorized Active Checks (Modules 4, 8, 11)
                if auth_level == AuthorizationLevel.AUTHORIZED_ACTIVE:
                    active_analyzer = ActiveSecurityAnalyzer(auth_mgr, auth_level)

                    # Module 8: Sensitive Files
                    if self.config.check_sensitive_files:
                        sf_findings = await active_analyzer.probe_sensitive_files(self.config.target_url, client)
                        finding_drafts.extend(sf_findings)

                    # Module 4: Directory Exposure
                    dir_findings = await active_analyzer.probe_directory_exposure(self.config.target_url, client)
                    finding_drafts.extend(dir_findings)

                    # Module 11: CORS Reflection
                    if self.config.check_insecure_config:
                        cors_findings = await active_analyzer.probe_cors_misconfiguration(self.config.target_url, client)
                        finding_drafts.extend(cors_findings)

        except Exception as e:
            logger.warning(f"Passive HTTP probe encountered exception: {str(e)}")

        if audit_job:
            audit_job.progress_percent = 50
            self.db.commit()

        # Module 2: TLS Configuration Checks
        if self.config.check_tls:
            tls_findings = PassiveSecurityAnalyzer.analyze_tls_configuration(
                self.config.target_url,
                allow_private=self.config.allow_private_ips,
            )
            finding_drafts.extend(tls_findings)

        # Module 10: Dependency Analysis (if manifests provided)
        if self.config.check_dependencies and self.config.manifest_paths:
            for m_path in self.config.manifest_paths:
                try:
                    import os
                    if os.path.exists(m_path):
                        with open(m_path, "r", encoding="utf-8") as f:
                            content = f.read()
                        m_type = "package.json" if "package.json" in m_path else "requirements.txt"
                        dep_findings = DependencyAnalyzer.scan_manifest_content(m_type, content, source_url=m_path)
                        finding_drafts.extend(dep_findings)
                except Exception:
                    pass

        # Module Playwright Runtime Checks (Mixed content & rendered secrets)
        if self.config.use_playwright and not self.config.target_url.startswith("http://127.0.0.1"):
            try:
                pw_findings = await PlaywrightSecurityInspector.inspect_page(
                    self.config.target_url,
                    timeout_ms=12000,
                    scan_secrets=self.config.check_secrets,
                    scan_source_maps=self.config.check_source_maps,
                )
                finding_drafts.extend(pw_findings)
            except Exception as e:
                logger.warning(f"Playwright security inspection skipped/failed: {str(e)}")

        # External Tool Adapters: OWASP ZAP
        zap = ZapAdapter()
        if await zap.is_zap_running():
            zap_findings = await zap.get_alerts_for_target(self.config.target_url)
            finding_drafts.extend(zap_findings)

        # 5. Deduplicate Drafts
        deduped_drafts: List[SecurityFindingDraft] = []
        seen_keys = set()
        for d in finding_drafts:
            k = (d.category.value, d.title, d.affected_url)
            if k not in seen_keys:
                seen_keys.add(k)
                deduped_drafts.append(d)

        # 6. Database Persistence
        created_findings: List[Finding] = []
        for draft in deduped_drafts:
            f = Finding(
                target_id=self.config.target_id,
                investigation_id=self.config.investigation_id,
                audit_job_id=self.config.audit_job_id,
                audit_type=AuditType.SECURITY.value,
                category=draft.category.value,
                title=draft.title,
                description=draft.description,
                severity=draft.severity,
                status=FindingStatus.DRAFT.value,
                affected_url=draft.affected_url,
                component_selector=draft.component_selector,
                reproduction_steps=draft.safe_reproduction,
                remediation_guidance=draft.remediation,
                cvss_score=draft.cvss_score,
                raw_details=json.dumps({
                    "confidence_score": draft.confidence_score,
                    "detection_method": draft.detection_method,
                    "is_passive": draft.is_passive,
                    "cve_id": draft.cve_id,
                    "evidence": draft.technical_evidence,
                }),
            )
            self.db.add(f)
            self.db.commit()
            self.db.refresh(f)

            # Attach evidence artifact
            ev = FindingEvidence(
                finding_id=f.id,
                target_id=self.config.target_id,
                evidence_type="HTTP_LOG",
                payload_data=json.dumps(draft.technical_evidence, indent=2),
                caption=f"Security evidence for {draft.title}",
            )
            self.db.add(ev)
            self.db.commit()
            created_findings.append(f)

        # 7. Update Job & Investigation Status
        if audit_job:
            audit_job.status = AuditJobStatus.COMPLETED.value
            audit_job.progress_percent = 100
            audit_job.completed_at = now_utc
            self.db.commit()

        if self.config.investigation_id:
            inv = self.db.query(Investigation).filter(Investigation.id == self.config.investigation_id).first()
            if inv:
                inv.status = InvestigationStatus.COMPLETED.value
                inv.completed_at = now_utc
                inv.summary = f"Security audit completed: {len(created_findings)} security issues identified (Auth Level: {auth_level.value})."
                self.db.commit()

        if target:
            target.last_investigated_at = now_utc
            self.db.commit()

        # Activity log
        results_summary = {
            "findings_count": len(created_findings),
            "authorization_level": auth_level.value,
            "target_url": self.config.target_url,
        }
        log = ActivityHistory(
            target_id=self.config.target_id,
            action=ActivityAction.AUDIT_EXECUTE.value,
            entity_type="AuditJob",
            entity_id=audit_job.id if audit_job else self.config.target_id,
            details=json.dumps(results_summary),
        )
        self.db.add(log)
        self.db.commit()

        return {
            "success": True,
            "target_id": self.config.target_id,
            "authorization_level": auth_level.value,
            "findings_count": len(created_findings),
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "category": f.category,
                    "severity": f.severity,
                    "affected_url": f.affected_url,
                }
                for f in created_findings
            ],
        }

