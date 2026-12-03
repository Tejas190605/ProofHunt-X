"""Module 11: Finding Validation API Router."""
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Finding, ValidationResult, ValidationStatus, ActivityHistory, ActivityAction
from app.schemas.finding import ValidationResultBase, ValidationResultResponse
from app.schemas.common import ResponseEnvelope

from app.services.validation_service import ValidationService

router = APIRouter()


@router.post("/findings/{finding_id}/validate", response_model=ResponseEnvelope[ValidationResultResponse], summary="Trigger Finding Validation")
async def validate_finding(finding_id: str, db: Session = Depends(get_db)):
    """Run automated empirical validation against a finding to verify exploitability."""
    try:
        result = await ValidationService.validate_finding(db, finding_id)
        return ResponseEnvelope(
            message=f"Validation executed: Status is {result.status}",
            data=result,
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.get("/findings/{finding_id}/validations", response_model=ResponseEnvelope[list[ValidationResultResponse]], summary="List Validation History")
def list_validations(finding_id: str, db: Session = Depends(get_db)):
    """Retrieve full validation history for a finding."""
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    validations = db.query(ValidationResult).filter(ValidationResult.finding_id == finding_id).order_by(ValidationResult.created_at.desc()).all()
    return ResponseEnvelope(data=validations)

