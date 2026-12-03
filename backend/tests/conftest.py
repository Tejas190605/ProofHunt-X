"""Pytest Shared Fixtures for ProofHunt X Backend."""
import pytest
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.database import Base
from app.config import settings


@pytest.fixture(autouse=True)
def isolate_test_directories(tmp_path: Path):
    """
    Prevent unit/integration tests from polluting workspace data/evidence/, data/reports/,
    data/lab_evidence/, or data/proofhuntx_lab.db during automated test runs.
    """
    orig_evidence = settings.EVIDENCE_DIR
    orig_reports = settings.REPORTS_DIR
    orig_lab_ev = settings.LAB_EVIDENCE_DIR
    orig_lab_db = settings.LAB_DATABASE_URL

    test_ev = tmp_path / "evidence"
    test_rep = tmp_path / "reports"
    test_lab_ev = tmp_path / "lab_evidence"
    test_ev.mkdir(parents=True, exist_ok=True)
    test_rep.mkdir(parents=True, exist_ok=True)
    test_lab_ev.mkdir(parents=True, exist_ok=True)

    settings.EVIDENCE_DIR = str(test_ev)
    settings.REPORTS_DIR = str(test_rep)
    settings.LAB_EVIDENCE_DIR = str(test_lab_ev)
    lab_db_path = str(tmp_path / "test_lab.db").replace("\\", "/")
    settings.LAB_DATABASE_URL = f"sqlite:///{lab_db_path}"
    try:
        yield
    finally:
        settings.EVIDENCE_DIR = orig_evidence
        settings.REPORTS_DIR = orig_reports
        settings.LAB_EVIDENCE_DIR = orig_lab_ev
        settings.LAB_DATABASE_URL = orig_lab_db
        from app.lab import lab_database
        if lab_database._default_lab_engine is not None and lab_db_path in str(lab_database._default_lab_engine.url):
            lab_database._default_lab_engine.dispose()
            lab_database._default_lab_engine = None
            lab_database._DefaultLabSessionLocal = None


@pytest.fixture(scope="function")
def db_session():
    """Create an isolated in-memory SQLite database session for unit testing."""
    engine = create_engine(
        "sqlite:///:memory:",
        echo=False,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)

