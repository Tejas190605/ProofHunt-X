"""Phase Y Workstream I: Researcher Portfolio & Activity Export API Router."""
from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session
from app.database import get_db
from app.schemas.common import ResponseEnvelope
from app.services.researcher_portfolio_service import ResearcherPortfolioService

router = APIRouter(prefix="/portfolio")


@router.get("", response_model=ResponseEnvelope[dict], summary="Get Verified Researcher Portfolio Metrics")
def get_researcher_portfolio(
    privacy_mode: str = Query(default="full", pattern="^(full|pseudonymous|anonymous)$"),
    db: Session = Depends(get_db),
):
    """Returns DB-backed researcher portfolio metrics and privacy-filtered disclosure activity."""
    return ResponseEnvelope(data=ResearcherPortfolioService.build_portfolio(db, privacy_mode=privacy_mode))


@router.get("/export", summary="Export Privacy-Filtered Researcher Portfolio")
def export_researcher_portfolio(
    format: str = Query(default="json", pattern="^(json|csv|md)$"),
    privacy_mode: str = Query(default="pseudonymous", pattern="^(full|pseudonymous|anonymous)$"),
    db: Session = Depends(get_db),
):
    """Exports verified portfolio metrics in JSON, CSV, or Markdown with configurable redaction."""
    content = ResearcherPortfolioService.export_portfolio(db, export_format=format, privacy_mode=privacy_mode)
    media_types = {
        "json": "application/json",
        "csv": "text/csv; charset=utf-8",
        "md": "text/markdown; charset=utf-8",
    }
    return Response(
        content=content,
        media_type=media_types[format],
        headers={"Content-Disposition": f'attachment; filename="proofhuntx_portfolio_{privacy_mode}.{format}"'},
    )

