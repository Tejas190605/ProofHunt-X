"""
Isolated SQLite WAL database & models for Controlled Laboratory experiments and benchmarks.
Strictly stores all lab targets, experiments (EXP-...), findings, and benchmark results
in `data/proofhuntx_lab.db`, completely isolated from `data/proofhuntx.db`.
"""
import os
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy import (
    create_engine,
    event,
    Column,
    String,
    Text,
    Integer,
    Float,
    Boolean,
    DateTime,
    ForeignKey,
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship, Session

from app.config import settings
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin


LabBase = declarative_base()


class LabExperiment(LabBase, UUIDMixin, TimestampMixin):
    """Tracks individual controlled lab audit runs with deterministic EXP-... tracking IDs."""

    __tablename__ = "lab_experiments"

    tracking_id = Column(String(64), unique=True, nullable=False, index=True)
    fixture_path = Column(String(128), nullable=False, index=True)
    fixture_name = Column(String(200), nullable=False)
    target_url = Column(String(500), nullable=False)
    lab_target_id = Column(String(36), nullable=True)
    investigation_id = Column(String(36), nullable=True)
    engines_executed = Column(Text, nullable=False)  # JSON list
    enable_active_security = Column(Boolean, default=True, nullable=False)
    status = Column(String(40), default="COMPLETED", nullable=False)
    raw_findings_count = Column(Integer, default=0, nullable=False)
    canonical_defects_count = Column(Integer, default=0, nullable=False)
    duration_ms = Column(Integer, default=0, nullable=False)
    notes = Column(Text, nullable=True)
    results_summary_json = Column(Text, nullable=True)


class LabBenchmarkRun(LabBase, UUIDMixin, TimestampMixin):
    """Tracks full 12-engine empirical benchmark evaluations across live controlled fixtures."""

    __tablename__ = "lab_benchmark_runs"

    tracking_id = Column(String(64), unique=True, nullable=False, index=True)
    base_url = Column(String(255), nullable=False)
    methodology_version = Column(String(32), default="phase_w_v1.0", nullable=False)
    fixtures_evaluated = Column(Integer, default=0, nullable=False)
    engines_evaluated = Column(Integer, default=0, nullable=False)
    total_duration_ms = Column(Integer, default=0, nullable=False)
    overall_tp = Column(Integer, default=0, nullable=False)
    overall_fp = Column(Integer, default=0, nullable=False)
    overall_fn = Column(Integer, default=0, nullable=False)
    overall_inconclusive = Column(Integer, default=0, nullable=False)
    summary_json = Column(Text, nullable=True)

    results = relationship(
        "LabBenchmarkResult",
        back_populates="benchmark_run",
        cascade="all, delete-orphan",
    )


class LabBenchmarkResult(LabBase, UUIDMixin, TimestampMixin):
    """Granular per-engine (and fixture breakdown) benchmark record with Wilson 95% CIs."""

    __tablename__ = "lab_benchmark_results"

    benchmark_run_id = Column(
        String(36),
        ForeignKey("lab_benchmark_runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    engine_name = Column(String(64), nullable=False, index=True)
    scope_level = Column(String(32), default="ENGINE_AGGREGATE", nullable=False)  # ENGINE_AGGREGATE or FIXTURE
    fixture_path = Column(String(128), nullable=True)
    raw_findings_count = Column(Integer, default=0, nullable=False)
    deduped_findings_count = Column(Integer, default=0, nullable=False)
    tp = Column(Integer, default=0, nullable=False)
    fp = Column(Integer, default=0, nullable=False)
    fn = Column(Integer, default=0, nullable=False)
    tn = Column(Integer, default=0, nullable=False)
    inconclusive = Column(Integer, default=0, nullable=False)
    precision_str = Column(String(64), nullable=False)
    recall_str = Column(String(64), nullable=False)
    f1_str = Column(String(64), nullable=False)
    fpr_str = Column(String(64), nullable=False)
    fnr_str = Column(String(64), nullable=False)
    precision_ci95 = Column(String(64), nullable=False)
    recall_ci95 = Column(String(64), nullable=False)
    duration_ms = Column(Integer, default=0, nullable=False)
    notes = Column(Text, nullable=True)

    benchmark_run = relationship("LabBenchmarkRun", back_populates="results")


def _configure_sqlite_wal(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA busy_timeout=5000")
    cursor.close()


def create_lab_session_factory(database_url: Optional[str] = None):
    """Creates an isolated engine + sessionmaker for proofhuntx_lab.db (never touches data/proofhuntx.db)."""
    url = database_url or settings.LAB_DATABASE_URL
    if url.startswith("sqlite:///"):
        db_file = Path(url.replace("sqlite:///", "", 1))
        if str(db_file) != ":memory:":
            db_file.parent.mkdir(parents=True, exist_ok=True)
    eng = create_engine(
        url,
        connect_args={"check_same_thread": False},
        echo=False,
    )
    event.listen(eng, "connect", _configure_sqlite_wal)
    Base.metadata.create_all(bind=eng)
    LabBase.metadata.create_all(bind=eng)
    return eng, sessionmaker(autocommit=False, autoflush=False, bind=eng)


_default_lab_engine = None
_DefaultLabSessionLocal = None


def get_lab_session_local():
    global _default_lab_engine, _DefaultLabSessionLocal
    url = settings.LAB_DATABASE_URL
    # Rebuild if setting was dynamically overridden by pytest
    if _default_lab_engine is None or str(_default_lab_engine.url) != url:
        _default_lab_engine, _DefaultLabSessionLocal = create_lab_session_factory(url)
    return _DefaultLabSessionLocal


def get_lab_db():
    """FastAPI dependency providing isolated lab SQLite session."""
    SessionCls = get_lab_session_local()
    db = SessionCls()
    try:
        yield db
    finally:
        db.close()

