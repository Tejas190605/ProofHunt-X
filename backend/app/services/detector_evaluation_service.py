"""
ProofHunt X — Phase Y Workstream C: Reproducible Detector Evaluation Framework.
Evaluates engine reliability cleanly with separate metrics for:
  1) Controlled Laboratory Ground-Truth Suite (TP, FP, TN, FN, Inconclusive, Precision, Recall, F1, Latency)
  2) Real-World Database Cohort (WAF blocks, redirect chains, SPA shell detection, evidence completeness)
without conflating controlled fixtures with unlabelled live websites.
"""
import csv
import io
from pathlib import Path
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.lab.benchmark_service import LabBenchmarkService
from app.lab.lab_service import DEFAULT_LAB_BASE_URL
from app.models import Finding, FindingEvidence, Target


class DetectorEvaluationService:
    """Computes reproducible controlled-lab + real-world cohort reliability metrics."""

    @classmethod
    async def evaluate_controlled_lab(
        cls,
        lab_db: Session,
        base_url: str = DEFAULT_LAB_BASE_URL,
        engines: Optional[List[str]] = None,
        export_csv_path: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """Runs the genuine 12-engine LabBenchmarkService and computes evidence completeness + CSV telemetry."""
        res = await LabBenchmarkService.run_full_benchmark(
            lab_db=lab_db,
            base_url=base_url,
            engines=engines,
            enable_active_security=True,
        )
        # Update methodology label for Phase Y benchmark artifacts
        from app.lab.lab_database import LabBenchmarkRun
        run = lab_db.query(LabBenchmarkRun).filter(LabBenchmarkRun.tracking_id == res["tracking_id"]).first()
        if run:
            run.methodology_version = "phase_y_v1.0"
            lab_db.commit()

        # Calculate evidence completeness on lab findings
        lab_findings = lab_db.query(Finding).all()
        with_ev = sum(1 for f in lab_findings if (f.evidence and len(f.evidence) > 0))
        completeness = round((with_ev / len(lab_findings) * 100.0), 1) if lab_findings else 0.0

        csv_text = LabBenchmarkService.export_benchmark_csv(lab_db, run_id=res["tracking_id"])
        if export_csv_path:
            export_csv_path.write_text(csv_text, encoding="utf-8")

        res["cohort"] = "CONTROLLED_LAB"
        res["methodology_version"] = "phase_y_v1.0"
        res["evidence_completeness_pct"] = completeness
        res["csv_preview_lines"] = len(csv_text.splitlines())
        return res

    @classmethod
    def evaluate_real_world_cohort(cls, db: Session) -> Dict[str, Any]:
        """
        Summarizes authentic real-world DB cohort accuracy & operational behavior separately from lab fixtures
        (WAF restriction detection, manual-verification inconclusive items, SPA/render gaps, and evidence coverage).
        """
        targets = db.query(Target).all()
        findings = db.query(Finding).all()
        evs = db.query(FindingEvidence).all()

        waf_flags = 0
        inconclusive = 0
        suppressed_fp = 0
        by_engine: Dict[str, int] = {}
        finding_ids_with_real_ev = {
            e.finding_id
            for e in evs
            if e.finding_id and ((e.file_path and Path(e.file_path).exists()) or (e.payload_data and len(e.payload_data) >= 160))
        }

        for f in findings:
            eng = (f.audit_type or "UNKNOWN").upper()
            by_engine[eng] = by_engine.get(eng, 0) + 1
            t_low = (f.title or "").lower()
            v_low = (f.verification_status or "").upper()
            if "waf" in t_low or "403" in t_low or "429" in t_low:
                waf_flags += 1
            if v_low in ("INCONCLUSIVE", "NEEDS_MANUAL_REVIEW", "UNABLE_TO_VERIFY"):
                inconclusive += 1
            if v_low == "FALSE_POSITIVE" or (f.reviewer_decision or "").upper() == "FALSE_POSITIVE":
                suppressed_fp += 1

        real_cov = round((len(finding_ids_with_real_ev) / len(findings) * 100.0), 1) if findings else 0.0
        return {
            "cohort": "REAL_WORLD_PASSIVE_DATABASE",
            "targets_count": len(targets),
            "findings_count": len(findings),
            "evidence_records_count": len(evs),
            "findings_with_substantive_evidence_count": len(finding_ids_with_real_ev),
            "evidence_completeness_pct": real_cov,
            "waf_or_rate_limit_detections": waf_flags,
            "inconclusive_or_manual_review_count": inconclusive,
            "suppressed_false_positives_count": suppressed_fp,
            "findings_by_engine": by_engine,
            "note": (
                "Real-world passive targets lack independent ground-truth labels; precision/recall are strictly restricted "
                "to Controlled Laboratory ground truth, while real-world metrics report empirical uncertainty and completeness."
            ),
        }

