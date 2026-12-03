"""Application configuration using Pydantic Settings."""
import os
from functools import lru_cache
from typing import List
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_DEFAULT_DB_PATH = os.path.join(_BASE_DIR, "data", "proofhuntx.db").replace("\\", "/")


class Settings(BaseSettings):
    """Application settings schema reading from environment variables or .env."""

    # Application Information
    APP_NAME: str = Field(default="ProofHunt X (Sanitized Portfolio Edition)", description="Application Name")
    APP_VERSION: str = Field(default="3.0.0", description="Application Version")
    APP_ENV: str = Field(default="development", description="Environment (development/production/testing)")
    DEBUG: bool = Field(default=True, description="Debug mode")
    PUBLIC_DEMO_MODE: bool = Field(default=True, description="Disable live external scanning and outreach server-side")

    # Network / Server Configuration
    BACKEND_HOST: str = Field(default="127.0.0.1", description="Backend bind host (strictly localhost)")
    BACKEND_PORT: int = Field(default=8000, description="Backend bind port")
    API_V1_PREFIX: str = Field(default="/api/v1", description="API v1 prefix")

    # Frontend / CORS
    FRONTEND_PORT: int = Field(default=5173, description="Frontend port")
    ALLOWED_ORIGINS: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173",
        description="Comma-separated allowed CORS origins"
    )

    # Database - Default to canonical data/proofhuntx.db in project root
    DATABASE_URL: str = Field(
        default=f"sqlite:///{_DEFAULT_DB_PATH}",
        description="SQLite Database connection URL"
    )

    # Playwright Automation Settings
    PLAYWRIGHT_HEADLESS: bool = Field(default=True, description="Run Playwright in headless mode")
    PLAYWRIGHT_TIMEOUT_MS: int = Field(default=30000, description="Default Playwright operation timeout in ms")
    PLAYWRIGHT_BROWSER: str = Field(default="chromium", description="Default browser engine")

    # Logging
    LOG_LEVEL: str = Field(default="INFO", description="Logging level")

    # Local Evidence Vault & Reports
    EVIDENCE_DIR: str = Field(
        default=os.path.join(_BASE_DIR, "data", "evidence"),
        description="Local storage directory for evidence artifacts"
    )
    REPORTS_DIR: str = Field(
        default=os.path.join(_BASE_DIR, "data", "reports"),
        description="Local storage directory for compiled reports"
    )
    LAB_DATABASE_URL: str = Field(
        default=f"sqlite:///{os.path.join(_BASE_DIR, 'data', 'proofhuntx_lab.db').replace(chr(92), '/')}",
        description="Isolated SQLite database URL for Controlled Laboratory experiments"
    )
    LAB_EVIDENCE_DIR: str = Field(
        default=os.path.join(_BASE_DIR, "data", "lab_evidence"),
        description="Isolated local storage directory for Controlled Laboratory evidence and screenshots"
    )

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore"
    )

    @property
    def cors_origins(self) -> List[str]:
        """Return parsed list of CORS origins."""
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",") if origin.strip()]


@lru_cache()
def get_settings() -> Settings:
    """Return cached application settings singleton."""
    return Settings()


settings = get_settings()

