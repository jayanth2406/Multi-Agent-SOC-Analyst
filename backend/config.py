"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import Literal
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def project_path(path: str | Path) -> Path:
    return PROJECT_ROOT / path


class Settings(BaseSettings):
    """Runtime settings for the Multi-Agent SOC Analyst system."""

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Execution Mode: rules | llm | system1 | hybrid
    triage_mode: Literal["rules", "llm", "system1", "hybrid"] = "rules"
    codex_executable: str = "codex"
    codex_model: str = "gpt-6-luna"
    codex_effort: Literal["low", "medium", "high"] = "low"
    codex_timeout: float = Field(default=90, gt=0)

    # Local Small System 1 Decision Model (<500MB)
    system1_model_path: str = Field(default="locals/models/system1-statistical.joblib")
    system1_confidence_threshold: float = Field(default=0.85, ge=0, le=1)
    system1_architecture: Literal["statistical", "neural"] = "statistical"
    system1_neural_model_path: str = "locals/models/system1-neural"
    system1_device: Literal["cpu", "cuda"] = "cpu"

    abuseipdb_api_key: str | None = None
    virustotal_api_key: str | None = None
    threat_intel_live: bool = False

    telemetry_db_path: str = "locals/data/soc_telemetry.db"
    review_db_path: str = "locals/data/soc_reviews.db"
    correlation_window_minutes: int = Field(default=30, gt=0, le=1440)


@lru_cache
def get_settings() -> Settings:
    """Return the cached application settings."""
    return Settings()
