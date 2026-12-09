"""Runtime configuration.

Secrets are read from environment variables or, preferably, from files
(Docker/Kubernetes secrets) via the ``*_FILE`` convention, e.g.
``REDFORGE_JWT_SECRET_FILE=/run/secrets/jwt_secret``.
"""
from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def _read_secret(name: str) -> str | None:
    file_var = os.environ.get(f"{name}_FILE")
    if file_var and Path(file_var).is_file():
        return Path(file_var).read_text().strip()
    return os.environ.get(name)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="REDFORGE_", env_file=".env", extra="ignore")

    env: str = "development"
    database_url: str = "sqlite:///./redforge.db"
    redis_url: str | None = None
    # "thread" runs agents in-process (dev/tests); "celery" dispatches to workers.
    executor: str = "thread"
    max_parallel_tasks: int = 4

    jwt_secret: str = Field(default_factory=lambda: _read_secret("REDFORGE_JWT_SECRET") or "")
    jwt_ttl_minutes: int = 60 * 8
    bootstrap_admin_user: str = "admin"
    bootstrap_admin_password: str | None = Field(default_factory=lambda: _read_secret("REDFORGE_BOOTSTRAP_ADMIN_PASSWORD"))

    evidence_dir: Path = Path("./data/evidence")
    upload_dir: Path = Path("./data/uploads")
    report_dir: Path = Path("./data/reports")
    cache_dir: Path = Path("./data/cache")

    # Tool execution limits
    default_tool_timeout: int = 600
    default_rate_limit_rps: float = 5.0
    task_max_attempts: int = 3
    task_stale_seconds: int = 1800

    # LLM
    ollama_url: str = "http://localhost:11434"
    default_llm_provider: str = "ollama"
    default_llm_model: str = "qwen3:8b"
    hf_api_url: str = "https://api-inference.huggingface.co/models"
    hf_token: str | None = Field(default_factory=lambda: _read_secret("REDFORGE_HF_TOKEN"))
    openai_base_url: str = "https://api.openai.com/v1"
    openai_api_key: str | None = Field(default_factory=lambda: _read_secret("REDFORGE_OPENAI_API_KEY"))
    llm_timeout: int = 120

    # Integrations
    nvd_api_key: str | None = Field(default_factory=lambda: _read_secret("REDFORGE_NVD_API_KEY"))
    zap_url: str | None = None
    zap_api_key: str | None = Field(default_factory=lambda: _read_secret("REDFORGE_ZAP_API_KEY"))
    burp_url: str | None = None  # e.g. http://127.0.0.1:1337/<api-key>
    attack_stix_url: str = (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
    )
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    epss_url: str = "https://api.first.org/data/v1/epss"
    sigma_rules_dir: Path | None = None
    ldap_bind_password: str | None = Field(default_factory=lambda: _read_secret("REDFORGE_LDAP_BIND_PASSWORD"))

    public_base_url: str = "http://localhost:8000"
    cors_origins: str = "http://localhost:5173,http://localhost:3000"

    def ensure_dirs(self) -> None:
        for d in (self.evidence_dir, self.upload_dir, self.report_dir, self.cache_dir):
            Path(d).mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    if not s.jwt_secret:
        if s.env == "production":
            raise RuntimeError("REDFORGE_JWT_SECRET (or REDFORGE_JWT_SECRET_FILE) must be set in production")
        s.jwt_secret = secrets.token_urlsafe(48)
    s.ensure_dirs()
    return s
