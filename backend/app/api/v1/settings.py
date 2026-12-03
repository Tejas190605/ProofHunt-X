"""Module 18: Application Settings CRUD API Router."""
from typing import List, Optional
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import ApplicationSetting
from app.schemas.setting import SettingCreate, SettingUpdate, SettingResponse
from app.schemas.common import ResponseEnvelope, PaginatedResponse
from app.exceptions import EntityNotFoundException
from app.utils.query_builder import apply_search, apply_sorting, paginate_query

router = APIRouter()


@router.get("/settings", response_model=ResponseEnvelope[PaginatedResponse[SettingResponse]], summary="List Settings")
def list_settings(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=100),
    category: Optional[str] = Query(None, description="Filter by setting category"),
    search: Optional[str] = Query(None, description="Search key or description"),
    sort_by: Optional[str] = Query("key"),
    sort_order: Optional[str] = Query("asc"),
    db: Session = Depends(get_db),
):
    """Fetch paginated local settings (secrets are automatically masked)."""
    query = db.query(ApplicationSetting)

    if category:
        query = query.filter(ApplicationSetting.category == category.lower())

    query = apply_search(query, ApplicationSetting, search, ["key", "description"])
    query = apply_sorting(query, ApplicationSetting, sort_by, sort_order, default_sort_field="key")
    items, total, pages = paginate_query(query, page, page_size)

    return ResponseEnvelope(
        data=PaginatedResponse(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            pages=pages,
        )
    )


@router.post("/settings", response_model=ResponseEnvelope[SettingResponse], status_code=status.HTTP_201_CREATED, summary="Create / Update Setting")
def set_setting(payload: SettingCreate, db: Session = Depends(get_db)):
    """Create or update a persistent configuration key-value pair."""
    setting = db.query(ApplicationSetting).filter(ApplicationSetting.key == payload.key).first()
    if not setting:
        setting = ApplicationSetting(**payload.model_dump())
        db.add(setting)
    else:
        setting.value = payload.value
        setting.category = payload.category
        if payload.description:
            setting.description = payload.description
        setting.is_secret = payload.is_secret

    db.commit()
    db.refresh(setting)
    return ResponseEnvelope(message="Setting saved successfully", data=setting)


@router.get("/settings/{key}", response_model=ResponseEnvelope[SettingResponse], summary="Get Setting")
def get_setting(key: str, db: Session = Depends(get_db)):
    """Retrieve an individual setting (secrets are masked in response)."""
    setting = db.query(ApplicationSetting).filter(ApplicationSetting.key == key).first()
    if not setting:
        raise EntityNotFoundException("Setting", key)
    return ResponseEnvelope(data=setting)


@router.put("/settings/{key}", response_model=ResponseEnvelope[SettingResponse], summary="Update Setting Value")
def update_setting(key: str, payload: SettingUpdate, db: Session = Depends(get_db)):
    """Update setting value or description."""
    setting = db.query(ApplicationSetting).filter(ApplicationSetting.key == key).first()
    if not setting:
        raise EntityNotFoundException("Setting", key)

    setting.value = payload.value
    if payload.description:
        setting.description = payload.description

    db.commit()
    db.refresh(setting)
    return ResponseEnvelope(message="Setting updated successfully", data=setting)


@router.delete("/settings/{key}", response_model=ResponseEnvelope[dict], summary="Delete Setting")
def delete_setting(key: str, db: Session = Depends(get_db)):
    """Delete a configuration setting."""
    setting = db.query(ApplicationSetting).filter(ApplicationSetting.key == key).first()
    if not setting:
        raise EntityNotFoundException("Setting", key)

    db.delete(setting)
    db.commit()
    return ResponseEnvelope(message="Setting deleted successfully", data={"key": key})
