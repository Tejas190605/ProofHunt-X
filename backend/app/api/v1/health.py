"""System Health & Readiness Probes."""
import os
import time
from fastapi import APIRouter, Depends, status, Response
from sqlalchemy.orm import Session
from sqlalchemy import text
from app.database import get_db
from app.config import get_settings

router = APIRouter()
settings = get_settings()
START_TIME = time.time()


@router.get("/health", summary="Liveness Probe")
def liveness_probe():
    """Verify application process is alive and responsive."""
    uptime_seconds = int(time.time() - START_TIME)
    return {
        "status": "healthy",
        "app_name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.APP_ENV,
        "uptime_seconds": uptime_seconds,
        "platform": "Windows 11 Local",
    }


@router.get("/health/ready", summary="Readiness Probe")
def readiness_probe(response: Response, db: Session = Depends(get_db)):
    """Deep readiness check: SQLite database connection, WAL mode verification, and storage availability."""
    db_healthy = False
    wal_active = False
    details = {}

    try:
        # Check SQLite connectivity
        db.execute(text("SELECT 1"))
        db_healthy = True

        # Check WAL mode
        res = db.execute(text("PRAGMA journal_mode;")).scalar()
        wal_active = (str(res).lower() == "wal")
        details["journal_mode"] = str(res)
    except Exception as exc:
        details["database_error"] = str(exc)

    # Check local data folder
    data_dir_exists = os.path.exists("data") or os.path.exists("../data")
    details["data_directory_ready"] = data_dir_exists

    is_ready = db_healthy and data_dir_exists

    if not is_ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return {
        "status": "ready" if is_ready else "degraded",
        "database_connected": db_healthy,
        "wal_mode_active": wal_active,
        "details": details,
    }
