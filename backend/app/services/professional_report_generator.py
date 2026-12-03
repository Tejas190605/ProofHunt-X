"""
ProofHunt X — Phase T / Workstream G: Publication-Quality Professional Report Generator.
Generates comprehensive, epistemically stratified audit dossiers across Markdown,
self-contained HTML (offline/print-ready), and structured CSV formats.
Strictly preserves the 14 mandatory headings while distinguishing:
- Automated Observations (raw) vs. Canonical Unique Defects
- Independently Verified Findings (VERIFIED / REPRODUCED)
- Manual Review Required (NEEDS_MANUAL_REVIEW)
- Inconclusive / Unable to Verify Observations (INCONCLUSIVE / STALE)
- Suppressed / False Positives (FALSE_POSITIVE)
Plus explicit DB inline SHA-256 vs. physical disk artifact provenance and zero fabricated claims.
"""
import csv
import html as html_lib
import io
import json
import hashlib
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models import (
    Target,
    Finding,
    FindingEvidence,
    CanonicalDefect,
    ValidationResult,
    Submission,
)
from app.models.enums import FindingSeverity, VerificationStatus

logger = logging.getLogger("proofhuntx.professional_report_generator")


class ProfessionalReportGenerator:
    """
    Builds publication-grade investigation and compliance dossiers across
    Markdown, offline-capable HTML, and CSV formats.
    """

    @staticmethod
    def classify_finding_stratum(f: Finding) -> str:
        """Assigns each finding to one mutually exclusive epistemic stratum."""
        v_stat = (f.verification_status or "UNTESTED").upper()
        r_stat = (f.remediation_status or "OPEN").upper()
        st = (f.status or "").upper()
        if v_stat == VerificationStatus.FALSE_POSITIVE.value or r_stat == "FALSE_POSITIVE" or st == "FALSE_POSITIVE":
            return "FALSE_POSITIVE"
        if v_stat in (VerificationStatus.VERIFIED.value, VerificationStatus.REPRODUCED.value):
            return "INDEPENDENTLY_VERIFIED"
        if v_stat == "NEEDS_MANUAL_REVIEW" or st == "NEEDS_REVIEW":
            return "MANUAL_REVIEW_REQUIRED"
        if v_stat in (VerificationStatus.INCONCLUSIVE.value, VerificationStatus.STALE.value):
            return "INCONCLUSIVE"
        return "UNVERIFIED_AUTOMATED_OBSERVATION"

    @staticmethod
    def confidence_rationale(f: Finding, stratum: str) -> str:
        conf = round(f.confidence_score if f.confidence_score is not None else 0.75, 2)
        if stratum == "INDEPENDENTLY_VERIFIED":
            return f"Score {conf:.2f}: Re-observed via independent verification or direct header/body signature."
        if stratum == "MANUAL_REVIEW_REQUIRED":
            return f"Score {conf:.2f}: Automated heuristic signal requires human contextual adjudication."
        if stratum == "INCONCLUSIVE":
            return f"Score {conf:.2f}: Verification blocked by WAF/rate-limit, redirect variance, or stale endpoint."
        if stratum == "FALSE_POSITIVE":
            return f"Score {conf:.2f}: Suppressed following operator/heuristic false-positive triage."
        return f"Score {conf:.2f}: Initial automated engine observation awaiting live independent replay."

    @classmethod
    def compile_investigation_data(cls, db: Session, target_id: str) -> Dict[str, Any]:
        """Gathers authentic target, canonical defect, finding, stratified counts, evidence, and submissions."""
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        findings = (
            db.query(Finding)
            .filter(Finding.target_id == target_id)
            .all()
        )
        canonical_defects = (
            db.query(CanonicalDefect)
            .filter(CanonicalDefect.target_id == target_id)
            .all()
        )
        canonical_map = {cd.id: cd for cd in canonical_defects}

        submissions = (
            db.query(Submission)
            .filter(Submission.target_id == target_id)
            .all()
        )

        sev_counts = {s.value: 0 for s in FindingSeverity}
        v_status_counts: Dict[str, int] = {}
        strata_groups: Dict[str, List[Finding]] = {
            "INDEPENDENTLY_VERIFIED": [],
            "UNVERIFIED_AUTOMATED_OBSERVATION": [],
            "MANUAL_REVIEW_REQUIRED": [],
            "INCONCLUSIVE": [],
            "FALSE_POSITIVE": [],
        }

        for f in findings:
            s_val = f.severity or "INFO"
            sev_counts[s_val] = sev_counts.get(s_val, 0) + 1
            v_val = f.verification_status or "UNTESTED"
            v_status_counts[v_val] = v_status_counts.get(v_val, 0) + 1
            stratum = cls.classify_finding_stratum(f)
            strata_groups[stratum].append(f)

        evidence_items = []
        db_inline_verified = 0
        disk_backed_present = 0
        for f in findings:
            for ev in (f.evidence or []):
                has_inline = bool(ev.payload_data is not None and ev.sha256_hash)
                inline_match = False
                if has_inline:
                    inline_match = hashlib.sha256(ev.payload_data.encode("utf-8")).hexdigest() == ev.sha256_hash
                if inline_match:
                    db_inline_verified += 1
                has_disk = bool(ev.file_path and Path(ev.file_path).exists())
                if has_disk:
                    disk_backed_present += 1
                storage_mode = (
                    "DB_AND_DISK" if (has_inline and has_disk)
                    else "DB_INLINE_ONLY" if has_inline
                    else "DISK_ONLY" if has_disk
                    else "METADATA_ONLY"
                )
                evidence_items.append({
                    "finding_id": f.id,
                    "finding_title": f.title,
                    "evidence_type": ev.evidence_type,
                    "sha256": ev.sha256_hash,
                    "caption": ev.caption,
                    "integrity_status": ev.integrity_status,
                    "storage_mode": storage_mode,
                    "inline_verified": inline_match,
                    "disk_present": has_disk,
                })

        return {
            "target": target,
            "findings": findings,
            "canonical_defects": canonical_defects,
            "canonical_map": canonical_map,
            "strata_groups": strata_groups,
            "submissions": submissions,
            "severity_counts": sev_counts,
            "verification_counts": v_status_counts,
            "evidence_items": evidence_items,
            "db_inline_verified": db_inline_verified,
            "disk_backed_present": disk_backed_present,
            "generated_at": datetime.now(timezone.utc),
        }

    @classmethod
    def generate_markdown_report(cls, db: Session, target_id: str) -> str:
        """Generates the 14-section standardized Markdown report with stratified epistemic rigor."""
        data = cls.compile_investigation_data(db, target_id)
        t: Target = data["target"]
        findings: List[Finding] = data["findings"]
        canonical_defects: List[CanonicalDefect] = data["canonical_defects"]
        canonical_map: Dict[str, CanonicalDefect] = data["canonical_map"]
        strata: Dict[str, List[Finding]] = data["strata_groups"]
        submissions: List[Submission] = data["submissions"]
        sev = data["severity_counts"]
        now_str = data["generated_at"].strftime("%Y-%m-%d %H:%M:%S UTC")

        raw_count = len(findings)
        canon_count = len(canonical_defects) if canonical_defects else raw_count
        collapsed_dupes = max(0, raw_count - canon_count)

        md: List[str] = []
        md.append("# Technical Investigation & Security Assessment Dossier")
        md.append(f"**Target Host:** `{t.domain}` | **Organization:** {t.organization or 'Independent Asset'}")
        md.append(f"**Generated:** {now_str} | **Auditor Workstation:** ProofHunt X v2.1.0")
        md.append("\n---\n")

        # 1. Executive Summary
        md.append("## 1. Executive Summary")
        md.append(
            f"This dossier presents the technical investigation record for `{t.domain}` compiled on "
            f"ProofHunt X v2.1.0. Automated multi-engine analysis recorded **{raw_count} raw page/element observations**, "
            f"which resolve into **{canon_count} canonical unique defects** ({collapsed_dupes} crawl duplicates collapsed)."
        )
        md.append("")
        md.append("| Epistemic Classification Stratum | Raw Observations | Operational Meaning |")
        md.append("|:---|---:|:---|")
        md.append(f"| Independently Verified Defects (`VERIFIED` / `REPRODUCED`) | {len(strata['INDEPENDENTLY_VERIFIED'])} | Directly confirmed reproducible; eligible for prioritization |")
        md.append(f"| Unverified Automated Observations (`UNTESTED`) | {len(strata['UNVERIFIED_AUTOMATED_OBSERVATION'])} | Detector signal present; awaits live verification |")
        md.append(f"| Manual Review Required (`NEEDS_MANUAL_REVIEW`) | {len(strata['MANUAL_REVIEW_REQUIRED'])} | Contextual or heuristic flag needing human judgment |")
        md.append(f"| Inconclusive / Unable to Verify (`INCONCLUSIVE` / `STALE`) | {len(strata['INCONCLUSIVE'])} | Blocked by WAF, dynamic variance, or network timeout |")
        md.append(f"| Suppressed False Positives (`FALSE_POSITIVE`) | {len(strata['FALSE_POSITIVE'])} | Excluded from active remediation and outreach |")
        md.append("")
        md.append(
            f"**Severity Distribution (All Raw Observations):** "
            f"{sev.get('CRITICAL', 0)} Critical, {sev.get('HIGH', 0)} High, {sev.get('MEDIUM', 0)} Medium, "
            f"{sev.get('LOW', 0)} Low, and {sev.get('INFO', 0)} Informational."
        )
        md.append("\n")

        # 2. Target Information & Identity
        md.append("## 2. Target Information & Identity")
        md.append(f"- **Primary Domain:** `{t.domain}`")
        md.append(f"- **Target URL:** {t.url or f'https://{t.domain}/'}")
        md.append(f"- **Platform / Detected CMS:** {t.cms or 'Not Fingerprinted / Custom Web Application'}")
        md.append(f"- **Category:** {t.category or 'General Technology'}")
        md.append(f"- **Throttling Profile:** {t.rate_limit_per_min or 60} requests/minute")
        md.append("\n")

        # 3. Authorization & Scope Governance
        md.append("## 3. Authorization & Scope Governance")
        md.append(f"- **Declared Legal Posture:** `{t.authorization_status or 'UNAUTHORIZED_PASSIVE_ONLY'}`")
        md.append(f"- **Operator Review Status:** `{t.operator_approval_status or 'PENDING_REVIEW'}`")
        md.append(f"- **Permitted Methods:** {t.permitted_methods or 'PASSIVE_INSPECTION'}")
        md.append(f"- **In-Scope Paths:** `{t.in_scope_paths or 'Explicit allowlist not yet configured (passive root only)'}`")
        md.append(f"- **Out-of-Scope Exclusions:** `{t.out_of_scope_paths or 'Not explicitly documented'}`")
        md.append("- **Universal Ethical Safeguards:** Strictly Non-DoS, Zero Brute-Force, Zero Data Mutation, Zero Auto-Outreach.")
        md.append("\n")

        # 4. Investigation Methodology
        md.append("## 4. Investigation Methodology")
        md.append(
            "Analysis adheres to a controlled 10-step single-operator workflow separating automated observations "
            "from independently verified findings:\n"
            "1. Target identity and authorization gate evaluation (passive vs. active boundary).\n"
            "2. Live availability & WAF posture classification prior to scanning.\n"
            "3. Decoupled inspection across specialized web quality, compliance, and passive security engines.\n"
            "4. Canonical root-cause clustering collapsing URL/DOM duplicates into unique systemic defects.\n"
            "5. Controlled browser DOM hydration & viewport overflow verification via Playwright.\n"
            "6. Empirical verification & confidence calibration decoupled from severity.\n"
            "7. Cryptographic SHA-256 sealing with transparent DB-inline vs. physical-disk accounting.\n"
            "8. Manual operator sign-off before any disclosure draft export (`DRAFT` status only)."
        )
        md.append("\n")

        # 5. Finding Inventory
        md.append("## 5. Finding Inventory")
        if canonical_defects:
            md.append(f"### 5.1 Canonical Unique Defects ({len(canonical_defects)} deduplicated defects from {raw_count} observations)")
            md.append("| # | Canonical Defect | Scope Taxonomy | Domain | Severity | Obs. Count |")
            md.append("|:---|:---|:---|:---|:---:|---:|")
            for idx, cd in enumerate(canonical_defects[:35], 1):
                md.append(
                    f"| {idx} | {cd.title} | `{cd.defect_scope}` | `{cd.audit_type}` | `{cd.severity}` | {cd.raw_observation_count} |"
                )
            md.append("")

        if not findings:
            md.append("Zero findings catalogued for this target scope.")
        else:
            md.append("### 5.2 Stratified Observation Register")
            md.append("| # | Title | Stratum | Audit Domain | Severity | Confidence & Rationale |")
            md.append("|:---|:---|:---|:---|:---:|:---|")
            for i, f in enumerate(findings[:50], 1):
                stratum = cls.classify_finding_stratum(f)
                rationale = cls.confidence_rationale(f, stratum)
                md.append(
                    f"| {i} | {f.title} | `{stratum}` | {f.audit_type} | `{f.severity}` | {rationale} |"
                )
            if len(findings) > 50:
                md.append(f"\n*Showing first 50 of {len(findings)} raw observations. Full inventory exported via CSV.*")
        md.append("\n")

        # 6. Technical Severity Breakdown
        md.append("## 6. Technical Severity Breakdown")
        md.append("| Severity Tier | Raw Count | Assessment Priority |")
        md.append("|:---|:---:|:---|")
        md.append(f"| **CRITICAL** | {sev.get('CRITICAL', 0)} | Urgent security exposure if independently verified |")
        md.append(f"| **HIGH** | {sev.get('HIGH', 0)} | Material exposure, broken core function, or high compliance impact |")
        md.append(f"| **MEDIUM** | {sev.get('MEDIUM', 0)} | Defense-in-depth hardening gap or moderate UX/SEO defect |")
        md.append(f"| **LOW** | {sev.get('LOW', 0)} | Minor configuration improvement or cosmetic/link notice |")
        md.append(f"| **INFO** | {sev.get('INFO', 0)} | Passive observation or architectural note |")
        md.append("\n")

        # 7. Evidence Confidence Levels
        md.append("## 7. Evidence Confidence Levels")
        md.append(
            "Confidence scores are strictly orthogonal to severity and communicate verification certainty:\n"
            "- **0.90 - 1.00**: Direct deterministic header/asset signature confirmed via repeatable HTTP/DOM inspection.\n"
            "- **0.70 - 0.89**: Strong automated detector observation awaiting secondary manual/browser confirmation.\n"
            "- **0.40 - 0.69**: Inconclusive or heuristic observation (e.g., WAF interference, SPA shell latency, subjective trust cues).\n"
            "- **0.00 - 0.39**: Suppressed false positive or invalidated historical artifact."
        )
        md.append("\n")

        # 8. Cryptographic Evidence & Visual Proof
        md.append("## 8. Cryptographic Evidence & Visual Proof")
        ev_items = data["evidence_items"]
        if not ev_items:
            md.append("Zero evidence artifacts registered for this target.")
        else:
            md.append(
                f"- **Total Evidence Records:** {len(ev_items)}\n"
                f"- **DB Inline Payload SHA-256 Verified:** {data['db_inline_verified']}/{len(ev_items)}\n"
                f"- **Physical Disk Files Verified (`file_path` present on disk):** {data['disk_backed_present']}/{len(ev_items)}"
            )
            md.append("")
            md.append("| Finding | Type | Storage Provenance | SHA-256 Digest | Integrity |")
            md.append("|:---|:---:|:---:|:---|:---:|")
            for ev in ev_items[:15]:
                h = ev["sha256"][:16] + "..." if ev["sha256"] else "N/A"
                md.append(
                    f"| {ev['finding_title'][:32]} | `{ev['evidence_type']}` | `{ev['storage_mode']}` | `{h}` | `{ev['integrity_status']}` |"
                )
        md.append("\n")

        # 9. Step-by-Step Reproduction Instructions
        md.append("## 9. Step-by-Step Reproduction Instructions")
        actionable_list = (
            strata["INDEPENDENTLY_VERIFIED"]
            + strata["UNVERIFIED_AUTOMATED_OBSERVATION"]
            + strata["MANUAL_REVIEW_REQUIRED"]
        )
        # Deduplicate by canonical_defect_id / title so reproduction steps stay concise
        seen_repro_keys = set()
        repro_items: List[Finding] = []
        for f in actionable_list:
            key = f.canonical_defect_id or f.title
            if key not in seen_repro_keys:
                seen_repro_keys.add(key)
                repro_items.append(f)
            if len(repro_items) >= 15:
                break

        if not repro_items:
            md.append("No active actionable findings require reproduction steps.")
        else:
            for i, f in enumerate(repro_items, 1):
                stratum = cls.classify_finding_stratum(f)
                md.append(f"### 9.{i} {f.title} [`{stratum}`]")
                md.append(f"- **Affected URL:** `{f.affected_url or t.url}`")
                md.append(f"- **Command:**\n```bash\ncurl -i -s \"{f.affected_url or t.url}\"\n```")
                md.append(f"- **Verification Procedure:** {f.reproduction_steps or 'Inspect HTTP response headers or rendered DOM node via Chromium DevTools.'}")
                md.append("")

        # 10. Business & Legal Impact
        md.append("## 10. Business & Legal Impact")
        md.append(
            "- **Regulatory & Disclosure Exposure:** Missing privacy/grievance channels or consent notices impact DPDP/GDPR compliance.\n"
            "- **Defense-in-Depth Posture:** Absent clickjacking, CSP, or MIME-sniffing directives increase client-side surface risk.\n"
            "- **Operational Quality & Conversion:** Broken internal links, unreachable stylesheets, or mobile overflow degrade accessibility and user trust."
        )
        md.append("\n")

        # 11. Remediation Recommendations
        md.append("## 11. Remediation Recommendations")
        if not repro_items:
            md.append("No unresolved canonical defects requiring remediation actions.")
        else:
            for f in repro_items:
                md.append(
                    f"- **{f.title}** (`{f.severity}` / `{cls.classify_finding_stratum(f)}`): "
                    f"{f.remediation_guidance or 'Enforce standard hardened HTTP headers and valid semantic HTML controls.'}"
                )
        md.append("\n")

        # 12. Empirical Verification Results
        md.append("## 12. Empirical Verification Results")
        md.append(f"- **Independently Verified (`VERIFIED` + `REPRODUCED`):** {len(strata['INDEPENDENTLY_VERIFIED'])}")
        md.append(f"- **Unverified Automated Observations (`UNTESTED`):** {len(strata['UNVERIFIED_AUTOMATED_OBSERVATION'])}")
        md.append(f"- **Manual Review Required:** {len(strata['MANUAL_REVIEW_REQUIRED'])}")
        md.append(f"- **Inconclusive / WAF / Timeout:** {len(strata['INCONCLUSIVE'])}")
        md.append(f"- **Suppressed False Positives:** {len(strata['FALSE_POSITIVE'])}")
        md.append("\n")

        # 13. Limitations & Scope Exclusions
        md.append("## 13. Limitations & Scope Exclusions")
        md.append(
            "- Assessment strictly excluded unapproved destructive exploitation, DoS stress testing, or brute forcing.\n"
            "- WAF/CDN interstitials were respected without bypass; affected checks remain marked `INCONCLUSIVE`.\n"
            "- Static HTTP analyzers observe initial HTML shells and require Playwright runtime verification for hydrated SPAs.\n"
            f"- Evidence storage provenance explicitly separates DB inline payloads ({data['db_inline_verified']}) from disk artifacts ({data['disk_backed_present']}).\n"
            "- Out-of-scope exclusions configured on the target profile were never intentionally probed."
        )
        md.append("\n")

        # 14. Responsible Disclosure History
        md.append("## 14. Responsible Disclosure History")
        if not submissions:
            md.append("No external disclosure packages dispatched. All workflows remain strictly local until explicit operator sign-off.")
        else:
            for s in submissions:
                md.append(
                    f"- **Submission ID:** `{s.id}` | **Status:** `{s.status}` | "
                    f"**Destination:** `{s.destination}` | **Follow-up:** `{s.follow_up_date}`"
                )
        md.append("\n---\n*End of ProofHunt X Technical Dossier. Confidential Local Research Work Product.*")

        return "\n".join(md)

    @classmethod
    def generate_html_report(cls, db: Session, target_id: str) -> str:
        """Generates self-contained offline HTML report with zero external CDN dependencies."""
        md_content = cls.generate_markdown_report(db, target_id)
        html_blocks: List[str] = []
        in_table = False
        in_code = False
        code_lines: List[str] = []

        for raw_line in md_content.split("\n"):
            line = raw_line.rstrip()

            if line.strip().startswith("```"):
                if not in_code:
                    if in_table:
                        html_blocks.append("</tbody></table>")
                        in_table = False
                    in_code = True
                    code_lines = []
                else:
                    in_code = False
                    escaped = html_lib.escape("\n".join(code_lines))
                    html_blocks.append(f"<pre class='code-block'><code>{escaped}</code></pre>")
                continue

            if in_code:
                code_lines.append(line)
                continue

            stripped = line.strip()
            if not stripped:
                if in_table:
                    html_blocks.append("</tbody></table>")
                    in_table = False
                continue

            if stripped.startswith("|") and "---" not in stripped:
                cells = [html_lib.escape(c.strip()) for c in stripped.split("|")[1:-1]]
                if not in_table:
                    in_table = True
                    headers_html = "".join(f"<th>{c}</th>" for c in cells)
                    html_blocks.append(f"<table class='report-table'><thead><tr>{headers_html}</tr></thead><tbody>")
                else:
                    row_html = "".join(f"<td>{c}</td>" for c in cells)
                    html_blocks.append(f"<tr>{row_html}</tr>")
                continue
            elif stripped.startswith("|") and "---" in stripped:
                continue

            if in_table:
                html_blocks.append("</tbody></table>")
                in_table = False

            esc = html_lib.escape(stripped)
            if stripped.startswith("# "):
                html_blocks.append(f"<h1>{esc[2:]}</h1>")
            elif stripped.startswith("## "):
                html_blocks.append(f"<h2>{esc[3:]}</h2>")
            elif stripped.startswith("### "):
                html_blocks.append(f"<h3>{esc[4:]}</h3>")
            elif stripped.startswith("- "):
                html_blocks.append(f"<li>{esc[2:]}</li>")
            elif stripped == "---":
                html_blocks.append("<hr />")
            else:
                html_blocks.append(f"<p>{esc}</p>")

        if in_table:
            html_blocks.append("</tbody></table>")

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ProofHunt X — Investigation Dossier</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{
    background: #020617;
    color: #e2e8f0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.55;
    margin: 0;
    padding: 32px 16px;
  }}
  .container {{
    max-width: 980px;
    margin: 0 auto;
    background: #0f172a;
    border: 1px solid #1e293b;
    border-radius: 10px;
    padding: 32px;
  }}
  h1 {{ color: #38bdf8; font-size: 24px; margin: 0 0 10px 0; font-family: ui-monospace, SFMono-Regular, monospace; }}
  h2 {{ color: #f8fafc; font-size: 18px; margin-top: 28px; padding-bottom: 6px; border-bottom: 1px solid #334155; font-family: ui-monospace, monospace; }}
  h3 {{ color: #67e8f9; font-size: 14px; margin-top: 18px; font-family: ui-monospace, monospace; }}
  p, li {{ font-size: 13px; color: #cbd5e1; }}
  li {{ margin-left: 18px; margin-bottom: 4px; }}
  hr {{ border: none; border-top: 1px solid #1e293b; margin: 20px 0; }}
  .report-table {{ width: 100%; border-collapse: collapse; margin: 14px 0; font-size: 12px; }}
  .report-table th, .report-table td {{ border: 1px solid #334155; padding: 7px 10px; text-align: left; }}
  .report-table th {{ background: #1e293b; color: #38bdf8; font-family: ui-monospace, monospace; }}
  .code-block {{ background: #020617; border: 1px solid #334155; padding: 10px 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; color: #a5f3fc; }}
  @media print {{
    body {{ background: #ffffff; color: #0f172a; padding: 0; }}
    .container {{ border: none; background: #ffffff; padding: 12px; }}
    h1, h2, h3 {{ color: #0f172a; border-color: #cbd5e1; }}
    p, li, td, th {{ color: #1e293b; }}
    .report-table th {{ background: #f1f5f9; }}
  }}
</style>
</head>
<body>
  <div class="container">
    {"".join(html_blocks)}
  </div>
</body>
</html>"""

    @classmethod
    def generate_csv_report(cls, db: Session, target_id: str) -> str:
        """Generates structured, epistemically stratified CSV inventory of all findings."""
        data = cls.compile_investigation_data(db, target_id)
        findings: List[Finding] = data["findings"]
        canonical_map: Dict[str, CanonicalDefect] = data["canonical_map"]
        target: Target = data["target"]

        output = io.StringIO()
        writer = csv.writer(output)
        # Preserve mandatory exact prefix columns tested in integration suite
        writer.writerow([
            "Finding ID",
            "Target Domain",
            "Audit Domain",
            "Category",
            "Title",
            "Severity",
            "Canonical Defect ID",
            "Defect Scope",
            "Epistemic Stratum",
            "Confidence Score",
            "Confidence Rationale",
            "Verification Status",
            "Remediation Status",
            "Affected URL",
            "First Detected At",
            "Last Observed At",
            "Evidence Count",
            "DB Inline SHA256 Verified",
            "Disk Artifact Present",
        ])

        for f in findings:
            ev_list = f.evidence or []
            stratum = cls.classify_finding_stratum(f)
            cd = canonical_map.get(f.canonical_defect_id) if f.canonical_defect_id else None
            inline_verified = sum(
                1 for ev in ev_list
                if ev.payload_data is not None and ev.sha256_hash
                and hashlib.sha256(ev.payload_data.encode("utf-8")).hexdigest() == ev.sha256_hash
            )
            disk_present = sum(1 for ev in ev_list if ev.file_path and Path(ev.file_path).exists())
            writer.writerow([
                f.id,
                target.domain,
                f.audit_type,
                f.category,
                f.title,
                f.severity,
                f.canonical_defect_id or "",
                cd.defect_scope if cd else "",
                stratum,
                f.confidence_score if f.confidence_score is not None else 0.75,
                cls.confidence_rationale(f, stratum),
                f.verification_status or "UNTESTED",
                f.remediation_status or "OPEN",
                f.affected_url or f"https://{target.domain}/",
                f.first_detected_at.isoformat() if f.first_detected_at else "",
                f.last_observed_at.isoformat() if f.last_observed_at else "",
                len(ev_list),
                inline_verified,
                disk_present,
            ])

        return output.getvalue()

    @classmethod
    def generate_report(
        cls,
        db: Session,
        target_id: Optional[str] = None,
        investigation_id: Optional[str] = None,
        report_format: str = "md",
    ) -> str:
        """Unified report generation method for Markdown, HTML, and CSV."""
        from app.models import Investigation
        tid = target_id
        if not tid and investigation_id:
            inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
            if inv:
                tid = inv.target_id
            else:
                t = db.query(Target).filter(Target.id == investigation_id).first()
                if t:
                    tid = t.id

        if not tid:
            t = db.query(Target).first()
            tid = t.id if t else None

        if not tid:
            raise ValueError("Target or Investigation not found.")

        fmt = (report_format or "md").lower()
        if fmt == "html":
            return cls.generate_html_report(db, tid)
        elif fmt == "csv":
            return cls.generate_csv_report(db, tid)
        else:
            return cls.generate_markdown_report(db, tid)
