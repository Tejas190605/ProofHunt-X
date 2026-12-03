"""
Controlled Laboratory & Engagement Readiness API Router (Workstreams A, B, H).
Strictly operates against isolated `data/proofhuntx_lab.db` without writing to
or modifying authentic baseline data in `data/proofhuntx.db`.
"""
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.schemas.common import ResponseEnvelope
from app.lab.lab_database import get_lab_db, LabExperiment, LabBenchmarkRun
from app.lab.ground_truth import LAB_FIXTURES, ALL_12_ENGINES
from app.lab.lab_service import LabService, DEFAULT_LAB_BASE_URL
from app.lab.benchmark_service import LabBenchmarkService
from app.services.engagement_readiness_service import EngagementReadinessService


router = APIRouter(prefix="/lab")


class RunLabExperimentRequest(BaseModel):
    fixture_path: str = "/vulnerable"
    engines: Optional[List[str]] = None
    enable_active_security: bool = True
    base_url: str = DEFAULT_LAB_BASE_URL
    notes: Optional[str] = None


class RunBenchmarkRequest(BaseModel):
    base_url: str = DEFAULT_LAB_BASE_URL
    engines: Optional[List[str]] = None
    enable_active_security: bool = True


@router.get("/status", response_model=ResponseEnvelope[Dict[str, Any]], summary="Controlled Lab Server Health")
async def get_lab_status(base_url: str = Query(default=DEFAULT_LAB_BASE_URL)):
    """Checks availability of http://127.0.0.1:8765 lab fixtures and reports isolated DB posture."""
    status_info = await LabService.check_server_status(base_url=base_url)
    return ResponseEnvelope(data=status_info)


@router.get("/fixtures", response_model=ResponseEnvelope[List[Dict[str, Any]]], summary="List Controlled Lab Fixtures & Ground Truth")
def list_lab_fixtures():
    """Returns fixture metadata, descriptions, applicable engines, and independently authored ground truth expectations."""
    return ResponseEnvelope(data=LAB_FIXTURES)


@router.get("/experiments", response_model=ResponseEnvelope[List[Dict[str, Any]]], summary="List Lab Experiments")
def list_lab_experiments(
    limit: int = Query(default=30, ge=1, le=200),
    lab_db: Session = Depends(get_lab_db),
):
    """Lists controlled lab runs recorded with deterministic EXP-... tracking IDs inside proofhuntx_lab.db."""
    rows = (
        lab_db.query(LabExperiment)
        .order_by(LabExperiment.created_at.desc())
        .limit(limit)
        .all()
    )
    import json
    items = [
        {
            "id": r.id,
            "tracking_id": r.tracking_id,
            "fixture_path": r.fixture_path,
            "fixture_name": r.fixture_name,
            "target_url": r.target_url,
            "engines_executed": json.loads(r.engines_executed) if r.engines_executed else [],
            "enable_active_security": r.enable_active_security,
            "status": r.status,
            "raw_findings_count": r.raw_findings_count,
            "canonical_defects_count": r.canonical_defects_count,
            "duration_ms": r.duration_ms,
            "notes": r.notes,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]
    return ResponseEnvelope(data=items)


@router.post("/run-experiment", response_model=ResponseEnvelope[Dict[str, Any]], summary="Execute Controlled Lab Experiment")
async def run_lab_experiment(
    payload: RunLabExperimentRequest,
    lab_db: Session = Depends(get_lab_db),
):
    """Runs selected real audit engines against a controlled local fixture and returns EXP-... tracking results."""
    health = await LabService.check_server_status(base_url=payload.base_url)
    if not health.get("online"):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Controlled lab server is unreachable at {payload.base_url}. Start scripts/controlled_lab_server.py first.",
        )
    try:
        res = await LabService.run_experiment(
            lab_db=lab_db,
            fixture_path=payload.fixture_path,
            engines=payload.engines,
            enable_active_security=payload.enable_active_security,
            base_url=payload.base_url,
            notes=payload.notes,
        )
        return ResponseEnvelope(
            data=res,
            message=f"Controlled experiment {res['tracking_id']} completed ({res['canonical_defects_count']} canonical / {res['raw_findings_count']} raw).",
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.get("/benchmarks", response_model=ResponseEnvelope[Dict[str, Any]], summary="List Ground Truth Benchmark Runs")
def list_benchmarks(
    run_id: Optional[str] = Query(default=None),
    lab_db: Session = Depends(get_lab_db),
):
    """Returns benchmark history and detailed metrics for the selected or latest BMK-... run."""
    runs = (
        lab_db.query(LabBenchmarkRun)
        .order_by(LabBenchmarkRun.created_at.desc())
        .limit(20)
        .all()
    )
    selected = None
    if run_id:
        selected = LabBenchmarkService.serialize_run(lab_db, run_id)
    elif runs:
        selected = LabBenchmarkService.serialize_run(lab_db, runs[0].id)

    return ResponseEnvelope(
        data={
            "runs": [
                {
                    "id": r.id,
                    "tracking_id": r.tracking_id,
                    "base_url": r.base_url,
                    "fixtures_evaluated": r.fixtures_evaluated,
                    "engines_evaluated": r.engines_evaluated,
                    "total_duration_ms": r.total_duration_ms,
                    "overall_tp": r.overall_tp,
                    "overall_fp": r.overall_fp,
                    "overall_fn": r.overall_fn,
                    "overall_inconclusive": r.overall_inconclusive,
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                }
                for r in runs
            ],
            "latest_run": selected,
            "supported_engines": ALL_12_ENGINES,
        }
    )


@router.post("/benchmark/run", response_model=ResponseEnvelope[Dict[str, Any]], summary="Execute 12-Engine Ground Truth Benchmark")
async def execute_full_benchmark(
    payload: Optional[RunBenchmarkRequest] = None,
    lab_db: Session = Depends(get_lab_db),
):
    """Runs all 12 real ProofHunt X engines across all controlled fixtures and persists statistically evaluated results."""
    req = payload or RunBenchmarkRequest()
    health = await LabService.check_server_status(base_url=req.base_url)
    if not health.get("online"):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Controlled lab server is offline at {req.base_url}. Start scripts/controlled_lab_server.py first.",
        )
    res = await LabBenchmarkService.run_full_benchmark(
        lab_db=lab_db,
        base_url=req.base_url,
        engines=req.engines,
        enable_active_security=req.enable_active_security,
    )
    return ResponseEnvelope(
        data=res,
        message=f"Benchmark {res['tracking_id']} completed in {res['total_duration_ms']} ms.",
    )


@router.get("/benchmarks/export-csv", summary="Export Lab Benchmark Results CSV")
def export_benchmark_csv(
    run_id: Optional[str] = Query(default=None),
    lab_db: Session = Depends(get_lab_db),
):
    """Exports empirical 12-engine benchmark metrics (TP/FP/FN/TN/Wilson 95% CI) as CSV."""
    try:
        csv_text = LabBenchmarkService.export_benchmark_csv(lab_db, run_id=run_id)
        return Response(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="PHASE_W_ENGINE_BENCHMARK_RESULTS.csv"'},
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.get("/engagement-readiness", response_model=ResponseEnvelope[Dict[str, Any]], summary="Evaluate Controlled Lab Engagement Readiness")
def evaluate_lab_engagement_readiness(
    base_url: str = Query(default=DEFAULT_LAB_BASE_URL),
    lab_db: Session = Depends(get_lab_db),
):
    """Evaluates the isolated Controlled Lab profile against all 7 mandatory Engagement Readiness criteria."""
    target = LabService.get_or_create_lab_target(lab_db, base_url=base_url)
    assessment = EngagementReadinessService.evaluate_target(lab_db, target.id)
    return ResponseEnvelope(data=assessment)


@router.get("/real-world-cohort-metrics", response_model=ResponseEnvelope[Dict[str, Any]], summary="Real-World Cohort Detector Metrics")
def get_real_world_cohort_metrics():
    """Returns separate non-gamed detector uncertainty and evidence completeness metrics from the production SQLite cohort."""
    from app.database import SessionLocal
    from app.services.detector_evaluation_service import DetectorEvaluationService
    db = SessionLocal()
    try:
        return ResponseEnvelope(data=DetectorEvaluationService.evaluate_real_world_cohort(db))
    finally:
        db.close()

