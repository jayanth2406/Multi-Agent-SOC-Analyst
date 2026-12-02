"""Application settings.

Secrets live only in `locals/.env` (gitignored) and, for Docker, a root `.env` (gitignored). Secret fields are `SecretStr`, so they never appear in repr/logs.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import AliasChoices, Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(str(ROOT / ".env"), str(ROOT / "locals" / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        populate_by_name=True,
    )

    # --- LLM agents: ANY OpenAI-compatible chat-completions endpoint (OpenAI, Azure OpenAI, OpenRouter, DeepSeek, Groq, vLLM, Ollama, ...)
    # Preferred names: LLM_API_KEY, LLM_API_URL, LLM_MODEL. Also accepted for convenience: OPENAI_API_KEY / OPENAI_BASE_URL and the
    # legacy COAREANA_API_KEY / COAREANA_API_URL.
    llm_api_key: SecretStr | None = Field(default=None, validation_alias=AliasChoices("LLM_API_KEY", "OPENAI_API_KEY", "COAREANA_API_KEY"))
    llm_api_url: str | None = Field(default=None, validation_alias=AliasChoices("LLM_API_URL", "OPENAI_BASE_URL", "COAREANA_API_URL"))
    llm_model: str = Field(default="deepseek-v4-1-flash-1017", validation_alias=AliasChoices("LLM_MODEL"))
    llm_timeout_s: float = 60.0
    llm_max_tool_rounds: int = 3
    # Requests-per-minute budget shared by every thread. Keep it at or below your provider's limit (a 10/min key needs 9);
    # the client also honours Retry-After.
    llm_rpm: int = 9

    # --- Optional threat-intel feeds (never required; absent => reported as "unavailable") -----
    abuseipdb_api_key: SecretStr | None = Field(default=None, validation_alias=AliasChoices("ABUSEIPDB_API_KEY"))
    virustotal_api_key: SecretStr | None = Field(default=None, validation_alias=AliasChoices("VIRUSTOTAL_API_KEY", "VIRUS_TOTAL_API_KEY"))
    otx_api_key: SecretStr | None = Field(default=None, validation_alias=AliasChoices("OTX_API_KEY", "ALIENVAULT_OTX_API_KEY"))

    # --- Triage agent v1 ----------------------------------------------------------------------
    triage_model_path: str = "models/triage_poc_large.joblib"
    asset_inventory_path: str = "data/poc/asset_inventory.yaml"
    repeat_source_threshold: int = 5
    repeat_source_window_hours: int = 24

    # Browser origins allowed to call the API (comma-separated). The dashboard's address must be listed.
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    # --- Paths --------------------------------------------------------------------------------
    poc_data_dir: str = "data/poc_alerts_large"
    mitre_catalog_path: str = "data/intel/mitre_attack_enterprise.json"
    report_drafts_dir: str = "data/demo/drafts"           # pre-written report drafts (one JSON per alert id), validated like LLM output
    dossier_dir: str | None = None                          # when set, the report stage writes its input here (for batch drafting)
    demo_seed_path: str = "data/demo/cases_seed.json"   # finished investigations, committed so demos never re-run the LLM
    state_dir: str = "locals/state"       # cases.db, audit trail (gitignored)
    log_dir: str = "locals/logs"

    @property
    def llm_configured(self) -> bool:
        return bool(self.llm_api_key and self.llm_api_url)

    def path(self, p: str) -> Path:
        q = Path(p)
        return q if q.is_absolute() else ROOT / q


@lru_cache
def get_settings() -> Settings:
    return Settings()
