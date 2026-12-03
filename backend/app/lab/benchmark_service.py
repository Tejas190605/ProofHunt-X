"""
Controlled Laboratory Automated Benchmark Runner & Statistical Scorer (Workstream B).

Executes all 12 genuine ProofHunt X audit engines against live controlled laboratory
fixtures (127.0.0.1:8765), deduplicates findings into unique defects before scoring,
compares outputs against independently authored ground truth, and computes TP/FP/FN/TN,
Precision, Recall, F1, FPR, FNR, and Wilson score 95% confidence intervals (explicitly
reporting "N/A" with denominator explanations whenever counts are zero).
"""
import csv
import io
import json
import math
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.lab.ground_truth import LAB_FIXTURES, ALL_12_ENGINES
from app.lab.lab_database import LabBenchmarkRun, LabBenchmarkResult
from app.lab.lab_service import LabService, DEFAULT_LAB_BASE_URL
from app.models import Investigation, Finding
from app.models.enums import InvestigationStatus
from app.services.canonical_finding_service import CanonicalFindingService
from app.services.false_positive_controller import FalsePositiveController, IssueClassification


class LabBenchmarkService:
    """Computes statistically honest multi-engine precision/recall benchmarks inside lab_db."""

    @staticmethod
    def wilson_ci_95(successes: int, trials: int) -> str:
        """Computes 95% Wilson score confidence interval or explicit N/A explanation."""
        if trials <= 0:
            return "N/A (denominator=0)"
        z = 1.96
        p = successes / trials
        z2 = z * z
        denom = 1.0 + z2 / trials
        center = (p + z2 / (2.0 * trials)) / denom
        margin = (
            z
            * math.sqrt(max(0.0, (p * (1.0 - p)) / trials + z2 / (4.0 * trials * trials)))
            / denom
        )
        lo = max(0.0, center - margin)
        hi = min(1.0, center + margin)
        return f"[{lo * 100:.1f}%, {hi * 100:.1f}%]"

    @staticmethod
    def _format_rate(num: int, den: int, zero_reason: str) -> str:
        if den <= 0:
            return f"N/A ({zero_reason})"
        return f"{(num / den) * 100:.1f}% ({num}/{den})"

    @staticmethod
    def _format_f1(tp: int, fp: int, fn: int) -> str:
        denom = 2 * tp + fp + fn
        if denom <= 0 or (tp + fp) == 0 or (tp + fn) == 0:
            return "N/A (requires TP+FP>0 and TP+FN>0)"
        f1 = (2.0 * tp) / denom
        return f"{f1 * 100:.1f}%"

    @staticmethod
    def _score_engine_on_fixture(
        eng_name: str,
        fixture: Dict[str, Any],
        raw_findings: List[Finding],
        exec_error: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Deduplicates findings per (fixture, engine) and scores 1-to-1 against ground truth."""
        # Deduplicate raw findings by canonical key within this fixture & engine
        dedup_map: Dict[str, Finding] = {}
        for f in raw_findings:
            ckey = CanonicalFindingService.build_canonical_key(f.title or "untitled")
            if ckey not in dedup_map:
                dedup_map[ckey] = f
        dedup_list = list(dedup_map.values())

        expected_for_eng = [
            ed for ed in fixture.get("expected_defects", [])
            if ed.get("engine") == eng_name
        ]

        if exec_error:
            return {
                "raw_count": len(raw_findings),
                "dedup_count": len(dedup_list),
                "tp": 0,
                "fp": 0,
                "fn": len(expected_for_eng),
                "tn": 0,
                "inconclusive": 1,
                "matched_defects": [],
                "missed_defects": [ed["defect_id"] for ed in expected_for_eng],
                "unmatched_findings": [],
                "note": f"Execution error/inconclusive: {exec_error}",
            }

        used_finding_idxs = set()
        matched_defects: List[str] = []
        missed_defects: List[str] = []

        # 1-to-1 greedy keyword match against independently specified expected defects
        for ed in expected_for_eng:
            keywords = [kw.lower() for kw in ed.get("keywords_any", []) if kw]
            matched_idx = None
            best_score = 0
            for idx, f in enumerate(dedup_list):
                if idx in used_finding_idxs:
                    continue
                haystack = f"{f.title or ''} {f.description or ''} {f.affected_url or ''}".lower()
                hits = sum(1 for kw in keywords if kw in haystack)
                if hits > best_score:
                    best_score = hits
                    matched_idx = idx
            if matched_idx is not None and best_score > 0:
                used_finding_idxs.add(matched_idx)
                matched_defects.append(ed["defect_id"])
            else:
                missed_defects.append(ed["defect_id"])

        fp = 0
        inconclusive = 0
        unmatched_titles: List[str] = []
        inconclusive_titles: List[str] = []
        for idx, f in enumerate(dedup_list):
            if idx in used_finding_idxs:
                continue
            v_status = (f.verification_status or "").upper()
            fp_tier, _ = FalsePositiveController.classify(f)
            if v_status in ("INCONCLUSIVE", "NEEDS_MANUAL_REVIEW") or fp_tier == IssueClassification.NEEDS_MANUAL_VERIFICATION:
                inconclusive += 1
                inconclusive_titles.append(f.title or "Untitled")
            else:
                fp += 1
                unmatched_titles.append(f.title or "Untitled")

        tp = len(matched_defects)
        fn = len(missed_defects)
        # True Negative applies at the cell level when an engine has 0 expected defects on a fixture and emits 0 FPs
        clean_surface = len(expected_for_eng) == 0
        tn = 1 if (clean_surface and fp == 0 and inconclusive == 0) else 0

        note_parts = []
        if matched_defects:
            note_parts.append(f"TP matched: {', '.join(matched_defects)}")
        if missed_defects:
            note_parts.append(f"FN missed: {', '.join(missed_defects)}")
        if unmatched_titles:
            note_parts.append(f"Unmatched (FP): {'; '.join(unmatched_titles[:4])}")
        if inconclusive_titles:
            note_parts.append(f"Inconclusive/Manual Review: {'; '.join(inconclusive_titles[:4])}")
        if tn == 1:
            note_parts.append("Clean TN pass (0 false alerts on expected clean surface)")

        return {
            "raw_count": len(raw_findings),
            "dedup_count": len(dedup_list),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "clean_surface_cell": 1 if clean_surface else 0,
            "clean_surface_fp_cell": 1 if (clean_surface and fp > 0) else 0,
            "inconclusive": inconclusive,
            "matched_defects": matched_defects,
            "missed_defects": missed_defects,
            "unmatched_findings": unmatched_titles,
            "inconclusive_findings": inconclusive_titles,
            "note": " | ".join(note_parts) if note_parts else "Evaluated cleanly.",
        }

    @classmethod
    async def run_full_benchmark(
        cls,
        lab_db: Session,
        base_url: str = DEFAULT_LAB_BASE_URL,
        engines: Optional[List[str]] = None,
        enable_active_security: bool = True,
    ) -> Dict[str, Any]:
        """Executes a full 12-engine benchmark across all applicable controlled lab fixtures."""
        LabService.ensure_lab_evidence_dirs()
        target = LabService.get_or_create_lab_target(lab_db, base_url=base_url)

        chosen_engines = [e.upper() for e in (engines or ALL_12_ENGINES)]
        tracking_id = f"BMK-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"

        run_rec = LabBenchmarkRun(
            tracking_id=tracking_id,
            base_url=base_url.rstrip("/"),
            methodology_version="phase_x_v2.0",
            fixtures_evaluated=len(LAB_FIXTURES),
            engines_evaluated=len(chosen_engines),
            total_duration_ms=0,
        )
        lab_db.add(run_rec)
        lab_db.commit()
        lab_db.refresh(run_rec)

        inv = Investigation(
            target_id=target.id,
            name=f"{tracking_id}: Full 12-Engine Ground Truth Benchmark",
            status=InvestigationStatus.RUNNING.value,
            started_at=datetime.now(timezone.utc),
        )
        lab_db.add(inv)
        lab_db.commit()
        lab_db.refresh(inv)

        t_benchmark_start = time.perf_counter()

        # Accumulate per-engine stats across all applicable fixtures
        eng_totals: Dict[str, Dict[str, Any]] = {
            e: {
                "fixtures": 0,
                "raw": 0,
                "dedup": 0,
                "tp": 0,
                "fp": 0,
                "fn": 0,
                "tn": 0,
                "clean_cells": 0,
                "clean_fp_cells": 0,
                "inconclusive": 0,
                "duration_ms": 0,
                "notes": [],
            }
            for e in chosen_engines
        }
        fixture_rows: List[LabBenchmarkResult] = []

        for fixture in LAB_FIXTURES:
            fixture_url = f"{base_url.rstrip('/')}{fixture['path']}"
            app_engines = [e for e in chosen_engines if e in fixture["applicable_engines"]]
            for eng_name in app_engines:
                exec_error: Optional[str] = None
                findings_list: List[Finding] = []
                duration_ms = 1
                try:
                    exec_res = await LabService.execute_single_engine_on_fixture(
                        lab_db=lab_db,
                        target=target,
                        investigation_id=inv.id,
                        fixture_url=fixture_url,
                        eng_name=eng_name,
                        enable_active_security=enable_active_security,
                    )
                    findings_list = exec_res["findings"]
                    duration_ms = exec_res["duration_ms"]
                    if isinstance(exec_res.get("raw_result"), dict) and exec_res["raw_result"].get("error"):
                        exec_error = str(exec_res["raw_result"]["error"])
                except Exception as exc:
                    exec_error = str(exc)

                scored = cls._score_engine_on_fixture(eng_name, fixture, findings_list, exec_error=exec_error)

                # Record fixture-level breakdown row
                tp_f, fp_f, fn_f, tn_f = scored["tp"], scored["fp"], scored["fn"], scored["tn"]
                fixture_rows.append(
                    LabBenchmarkResult(
                        benchmark_run_id=run_rec.id,
                        engine_name=eng_name,
                        scope_level="FIXTURE",
                        fixture_path=fixture["path"],
                        raw_findings_count=scored["raw_count"],
                        deduped_findings_count=scored["dedup_count"],
                        tp=tp_f,
                        fp=fp_f,
                        fn=fn_f,
                        tn=tn_f,
                        inconclusive=scored["inconclusive"],
                        precision_str=cls._format_rate(tp_f, tp_f + fp_f, "TP+FP=0"),
                        recall_str=cls._format_rate(tp_f, tp_f + fn_f, "TP+FN=0"),
                        f1_str=cls._format_f1(tp_f, fp_f, fn_f),
                        fpr_str=cls._format_rate(fp_f, fp_f + tn_f, "FP+TN=0"),
                        fnr_str=cls._format_rate(fn_f, fn_f + tp_f, "TP+FN=0"),
                        precision_ci95=cls.wilson_ci_95(tp_f, tp_f + fp_f),
                        recall_ci95=cls.wilson_ci_95(tp_f, tp_f + fn_f),
                        duration_ms=duration_ms,
                        notes=scored["note"],
                    )
                )

                agg = eng_totals[eng_name]
                agg["fixtures"] += 1
                agg["raw"] += scored["raw_count"]
                agg["dedup"] += scored["dedup_count"]
                agg["tp"] += tp_f
                agg["fp"] += fp_f
                agg["fn"] += fn_f
                agg["tn"] += tn_f
                agg["clean_cells"] += scored["clean_surface_cell"]
                agg["clean_fp_cells"] += scored["clean_surface_fp_cell"]
                agg["inconclusive"] += scored["inconclusive"]
                agg["duration_ms"] += duration_ms
                agg["notes"].append(f"[{fixture['path']}] {scored['note']}")

        total_duration_ms = max(1, int((time.perf_counter() - t_benchmark_start) * 1000))
        inv.status = InvestigationStatus.COMPLETED.value
        inv.completed_at = datetime.now(timezone.utc)

        overall_tp = sum(v["tp"] for v in eng_totals.values())
        overall_fp = sum(v["fp"] for v in eng_totals.values())
        overall_fn = sum(v["fn"] for v in eng_totals.values())
        overall_tn = sum(v["tn"] for v in eng_totals.values())
        overall_clean_cells = sum(v["clean_cells"] for v in eng_totals.values())
        overall_clean_fp_cells = sum(v["clean_fp_cells"] for v in eng_totals.values())
        overall_inc = sum(v["inconclusive"] for v in eng_totals.values())

        aggregate_rows: List[LabBenchmarkResult] = []
        for eng_name in chosen_engines:
            agg = eng_totals[eng_name]
            tp_e, fp_e, fn_e, tn_e = agg["tp"], agg["fp"], agg["fn"], agg["tn"]
            aggregate_rows.append(
                LabBenchmarkResult(
                    benchmark_run_id=run_rec.id,
                    engine_name=eng_name,
                    scope_level="ENGINE_AGGREGATE",
                    fixture_path="*ALL_APPLICABLE*",
                    raw_findings_count=agg["raw"],
                    deduped_findings_count=agg["dedup"],
                    tp=tp_e,
                    fp=fp_e,
                    fn=fn_e,
                    tn=tn_e,
                    inconclusive=agg["inconclusive"],
                    precision_str=cls._format_rate(tp_e, tp_e + fp_e, "TP+FP=0"),
                    recall_str=cls._format_rate(tp_e, tp_e + fn_e, "TP+FN=0"),
                    f1_str=cls._format_f1(tp_e, fp_e, fn_e),
                    fpr_str=cls._format_rate(agg["clean_fp_cells"], agg["clean_cells"], "clean_cells=0"),
                    fnr_str=cls._format_rate(fn_e, fn_e + tp_e, "TP+FN=0"),
                    precision_ci95=cls.wilson_ci_95(tp_e, tp_e + fp_e),
                    recall_ci95=cls.wilson_ci_95(tp_e, tp_e + fn_e),
                    duration_ms=agg["duration_ms"],
                    notes=f"Fixtures evaluated={agg['fixtures']} | " + " ; ".join(agg["notes"][:3]),
                )
            )

        for r in aggregate_rows + fixture_rows:
            lab_db.add(r)

        summary_payload = {
            "methodology_note": (
                "Finding-level precision/recall measure unique deduplicated defects; "
                "clean-surface specificity/FPR are strictly evaluated per clean fixture-engine cell "
                "(not mixed with finding-count denominators)."
            ),
            "overall_tp": overall_tp,
            "overall_fp": overall_fp,
            "overall_fn": overall_fn,
            "overall_tn": overall_tn,
            "overall_inconclusive": overall_inc,
            "overall_precision": cls._format_rate(overall_tp, overall_tp + overall_fp, "TP+FP=0"),
            "overall_precision_ci95": cls.wilson_ci_95(overall_tp, overall_tp + overall_fp),
            "overall_recall": cls._format_rate(overall_tp, overall_tp + overall_fn, "TP+FN=0"),
            "overall_recall_ci95": cls.wilson_ci_95(overall_tp, overall_tp + overall_fn),
            "overall_f1": cls._format_f1(overall_tp, overall_fp, overall_fn),
            "overall_fnr": cls._format_rate(overall_fn, overall_fn + overall_tp, "TP+FN=0"),
            "clean_surface_cells_evaluated": overall_clean_cells,
            "clean_surface_tn_cells": overall_tn,
            "clean_surface_fp_cells": overall_clean_fp_cells,
            "clean_surface_specificity": cls._format_rate(overall_tn, overall_clean_cells, "clean_cells=0"),
            "clean_surface_fpr": cls._format_rate(overall_clean_fp_cells, overall_clean_cells, "clean_cells=0"),
            "overall_fpr": cls._format_rate(overall_clean_fp_cells, overall_clean_cells, "clean_cells=0"),
        }

        run_rec.total_duration_ms = total_duration_ms
        run_rec.overall_tp = overall_tp
        run_rec.overall_fp = overall_fp
        run_rec.overall_fn = overall_fn
        run_rec.overall_inconclusive = overall_inc
        run_rec.summary_json = json.dumps(summary_payload, indent=2)

        lab_db.commit()
        lab_db.refresh(run_rec)
        return cls.serialize_run(lab_db, run_rec.id)

    @classmethod
    def serialize_run(cls, lab_db: Session, run_id: str) -> Dict[str, Any]:
        run_rec = (
            lab_db.query(LabBenchmarkRun)
            .filter(or_(LabBenchmarkRun.id == run_id, LabBenchmarkRun.tracking_id == run_id))
            .first()
        )
        if not run_rec:
            raise ValueError(f"Benchmark run {run_id} not found.")
        rows = (
            lab_db.query(LabBenchmarkResult)
            .filter(LabBenchmarkResult.benchmark_run_id == run_rec.id)
            .order_by(LabBenchmarkResult.scope_level, LabBenchmarkResult.engine_name, LabBenchmarkResult.fixture_path)
            .all()
        )
        summary = json.loads(run_rec.summary_json) if run_rec.summary_json else {}
        return {
            "id": run_rec.id,
            "tracking_id": run_rec.tracking_id,
            "base_url": run_rec.base_url,
            "methodology_version": run_rec.methodology_version,
            "fixtures_evaluated": run_rec.fixtures_evaluated,
            "engines_evaluated": run_rec.engines_evaluated,
            "total_duration_ms": run_rec.total_duration_ms,
            "overall_tp": run_rec.overall_tp,
            "overall_fp": run_rec.overall_fp,
            "overall_fn": run_rec.overall_fn,
            "overall_inconclusive": run_rec.overall_inconclusive,
            "summary": summary,
            "created_at": run_rec.created_at.isoformat() if run_rec.created_at else None,
            "engine_aggregates": [
                cls._serialize_result(r) for r in rows if r.scope_level == "ENGINE_AGGREGATE"
            ],
            "fixture_breakdown": [
                cls._serialize_result(r) for r in rows if r.scope_level == "FIXTURE"
            ],
        }

    @staticmethod
    def _serialize_result(r: LabBenchmarkResult) -> Dict[str, Any]:
        return {
            "id": r.id,
            "engine_name": r.engine_name,
            "scope_level": r.scope_level,
            "fixture_path": r.fixture_path,
            "raw_findings_count": r.raw_findings_count,
            "deduped_findings_count": r.deduped_findings_count,
            "tp": r.tp,
            "fp": r.fp,
            "fn": r.fn,
            "tn": r.tn,
            "inconclusive": r.inconclusive,
            "precision": r.precision_str,
            "precision_ci95": r.precision_ci95,
            "recall": r.recall_str,
            "recall_ci95": r.recall_ci95,
            "f1_score": r.f1_str,
            "fpr": r.fpr_str,
            "fnr": r.fnr_str,
            "duration_ms": r.duration_ms,
            "notes": r.notes,
        }

    @classmethod
    def export_benchmark_csv(cls, lab_db: Session, run_id: Optional[str] = None) -> str:
        """Generates structured CSV matching PHASE_W_ENGINE_BENCHMARK_RESULTS.csv."""
        if run_id:
            run_rec = (
                lab_db.query(LabBenchmarkRun)
                .filter(or_(LabBenchmarkRun.id == run_id, LabBenchmarkRun.tracking_id == run_id))
                .first()
            )
        else:
            run_rec = lab_db.query(LabBenchmarkRun).order_by(LabBenchmarkRun.created_at.desc()).first()
        if not run_rec:
            raise ValueError("No benchmark runs exist in lab database.")

        data = cls.serialize_run(lab_db, run_rec.id)
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "Benchmark Run ID",
            "Engine",
            "Scope Level",
            "Fixture Path",
            "Raw Findings",
            "Deduplicated Findings",
            "TP",
            "FP",
            "FN",
            "TN",
            "Inconclusive",
            "Precision",
            "Precision 95% CI",
            "Recall",
            "Recall 95% CI",
            "F1 Score",
            "FPR",
            "FNR",
            "Runtime (ms)",
            "Notes",
        ])

        for r in data["engine_aggregates"] + data["fixture_breakdown"]:
            writer.writerow([
                data["tracking_id"],
                r["engine_name"],
                r["scope_level"],
                r["fixture_path"],
                r["raw_findings_count"],
                r["deduped_findings_count"],
                r["tp"],
                r["fp"],
                r["fn"],
                r["tn"],
                r["inconclusive"],
                r["precision"],
                r["precision_ci95"],
                r["recall"],
                r["recall_ci95"],
                r["f1_score"],
                r["fpr"],
                r["fnr"],
                r["duration_ms"],
                r["notes"],
            ])

        return output.getvalue()

