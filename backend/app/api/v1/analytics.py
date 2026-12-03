"""Module 17: Advanced Analytics & Intelligence API Router."""
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, Query, Response, HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.schemas.common import ResponseEnvelope
from app.schemas.analytics import FullAnalyticsOverview, TargetComparisonData
from app.services.analytics_service import AnalyticsService

router = APIRouter()


@router.get("/analytics/overview", response_model=ResponseEnvelope[FullAnalyticsOverview], summary="Advanced Research Analytics Overview")
def get_analytics_overview(
    target_id: Optional[str] = Query(None, description="Filter analytics by specific target UUID"),
    audit_type: Optional[str] = Query(None, description="Filter by audit domain (SECURITY, FUNCTIONAL, etc.)"),
    category: Optional[str] = Query(None, description="Filter by finding category"),
    time_range: Optional[str] = Query("all", description="Predefined time horizon: '7d', '30d', '90d', or 'all'"),
    start_date: Optional[datetime] = Query(None, description="Custom start date filter"),
    end_date: Optional[datetime] = Query(None, description="Custom end date filter"),
    db: Session = Depends(get_db),
):
    """
    Computes rigorous longitudinal research intelligence:
    - Target analytics (domains investigated, frequency timeline, findings per site).
    - Finding analytics (categories, severity bands, validated vs false positives, duplicates, confidence).
    - Opportunity analytics (bounty programs, recognition programs, general reporting, verification rates).
    - Submission analytics (reports submitted, acceptance/rejection/response rates, average response time).
    - Reward analytics (strictly confirmed vs pending rewards, program distribution, recognition count).
    """
    data = AnalyticsService.compute_full_analytics(
        db=db,
        target_id=target_id,
        audit_type=audit_type,
        category=category,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
    )
    return ResponseEnvelope(message="Analytics computed from actual database records", data=data)


@router.get("/analytics/comparison", response_model=ResponseEnvelope[TargetComparisonData], summary="Compare Two Targets")
def compare_targets(
    target_a: str = Query(..., description="First Target UUID to compare"),
    target_b: str = Query(..., description="Second Target UUID to compare"),
    db: Session = Depends(get_db),
):
    """Compares security posture, finding volume, criticals, and rewards between two targets."""
    if target_a == target_b:
        raise HTTPException(status_code=400, detail="Please select two distinct targets for comparison.")

    data = AnalyticsService.compare_targets(db, target_a, target_b)
    return ResponseEnvelope(message="Target comparison computed successfully", data=data)


@router.get("/analytics/export", summary="Export Research Statistics (CSV)")
def export_analytics_csv(
    target_id: Optional[str] = Query(None, description="Filter export by specific target UUID"),
    db: Session = Depends(get_db),
):
    """Export complete research statistics, findings breakdown, and severity distributions as CSV."""
    csv_content = AnalyticsService.generate_csv_export(db, target_id=target_id)
    filename = f"proofhuntx_analytics_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"

    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/analytics/revenue-breakdown", summary="Phase AD Revenue Analytics (Strict Potential vs Confirmed Separation)")
def get_revenue_breakdown(
    db: Session = Depends(get_db),
):
    """
    Returns strict financial breakdown for independent researchers:
    - Potential vs Offered vs Confirmed vs Received in USD & INR.
    - Zero potential represented as income ($0.00 authentic baseline).
    - Non-monetary recognitions (HoF, Swag, Certs, CVEs).
    - Commercial quality proposals.
    """
    data = AnalyticsService.compute_phase_ad_revenue_analytics(db)
    return ResponseEnvelope(message="Phase AD revenue analytics computed from authentic ledgers", data=data)

