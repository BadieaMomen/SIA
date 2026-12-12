"""Application settings loaded from environment variables / SIA/.env."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

_SIA_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Configuration for SIA backend, database, and local tools."""

    model_config = SettingsConfigDict(
        env_file=str(_SIA_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    postgres_db: str = "aegis"
    postgres_user: str = "aegis"
    postgres_password: str = ""
    postgres_port: int = 55432
    database_url_override: str | None = None

    sia_host: str = "127.0.0.1"
    sia_port: int = 8000
    sia_cors_origins: str = "http://127.0.0.1:5173,http://localhost:5173"
    sia_evidence_dir: str = "evidence"
    sia_reports_dir: str = "reports"
    sia_nmap_image: str = "kali-nmap:latest"

    @property
    def database_url(self) -> str:
        """Return SQLAlchemy psycopg3 connection URL."""
        if self.database_url_override:
            return self.database_url_override
        return (
            f"postgresql+psycopg://{self.postgres_user}:{self.postgres_password}"
            f"@127.0.0.1:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def evidence_dir_path(self) -> Path:
        p = Path(self.sia_evidence_dir)
        return p if p.is_absolute() else _SIA_ROOT / p

    @property
    def reports_dir_path(self) -> Path:
        p = Path(self.sia_reports_dir)
        return p if p.is_absolute() else _SIA_ROOT / p

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.sia_cors_origins.split(",") if o.strip()]


def get_settings() -> Settings:
    """Return a fresh Settings instance."""
    return Settings()
