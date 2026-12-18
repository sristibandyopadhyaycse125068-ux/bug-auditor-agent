from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application configuration loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # LLM configuration (Dual-Model Router)
    google_api_key: str = Field(default="", description="Google Gemini API key")
    scout_model: str = Field(
        default="gemini-3.5-flash-lite",
        description="Fast model for log parsing, file windowing, and tool routing",
    )
    reasoning_model: str = Field(
        default="gemini-3.8-flash",
        description="Deep reasoning model for root-cause localization, repro tests, patching, and critic review",
    )

    # Agent state machine, context & budget controls
    max_retries: int = Field(default=3, ge=1, le=10)
    max_file_window_lines: int = Field(default=150, ge=20, le=500)
    max_audit_files: int = Field(default=5, ge=1, le=25)
    max_hotspots_per_audit: int = Field(default=5, ge=1, le=25)
    max_session_tokens: int = Field(default=300_000, ge=1, le=5_000_000)
    max_concurrent_audits: int = Field(default=1, ge=1, le=5)
    flakiness_repeat_count: int = Field(default=5, ge=2, le=20)

    # Docker sandbox security limits
    sandbox_image: str = Field(default="bug-auditor-sandbox:latest")
    sandbox_mem_limit: str = Field(default="2g")
    sandbox_nano_cpus: int = Field(default=1_000_000_000)
    sandbox_timeout_seconds: int = Field(default=45, ge=5, le=300)
    sandbox_bootstrap_timeout_seconds: int = Field(default=180, ge=30, le=600)
    allow_local_sandbox_fallback: bool = Field(
        default=False,
        description="Optional local temp-dir subprocess fallback when Docker daemon is offline (trusted repos only)",
    )

    # Workspace & API settings
    workspace_root: Path = Field(default=Path("./.audits"))
    api_host: str = Field(default="0.0.0.0")
    api_port: int = Field(default=8000)
    cors_origins: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173"
    )

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def project_root(self) -> Path:
        return Path(__file__).resolve().parent.parent

    @property
    def dockerfile_path(self) -> Path:
        return self.project_root / "docker" / "Sandbox.Dockerfile"

    def ensure_workspace_root(self) -> Path:
        resolved = self.workspace_root.resolve()
        resolved.mkdir(parents=True, exist_ok=True)
        return resolved


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached singleton settings instance."""
    return Settings()
