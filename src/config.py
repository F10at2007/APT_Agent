"""Project-relative defaults and environment configuration."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, SecretStr

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_QUERY_LIMIT = 30
DEFAULT_SIGMA_ALERT_LIMIT = 1000
DEFAULT_MAX_STEPS = 10


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True)

    base_url: str
    api_key: SecretStr
    model_name: str
    disable_thinking: bool = False
    finalize_thinking: bool = False
    stream_completions: bool = True
    request_timeout: float = Field(default=120.0, gt=0, allow_inf_nan=False)
    log_path: Path
    sigma_rules_path: Path
    max_steps: int = Field(ge=1)
    sigma_alert_limit: int = Field(default=DEFAULT_SIGMA_ALERT_LIMIT, ge=1)

    @classmethod
    def load(cls, env_file: Path | None = PROJECT_ROOT / ".env") -> Settings:
        if env_file is not None:
            load_dotenv(env_file)
        return cls(
            base_url=os.getenv("BASE_URL", "https://api.openai.com/v1").strip(),
            api_key=SecretStr(os.getenv("API_KEY", "").strip()),
            model_name=os.getenv("MODEL_NAME", "").strip(),
            disable_thinking=os.getenv("DISABLE_THINKING", "").strip().lower() in {"1", "true", "yes", "on"},
            finalize_thinking=os.getenv("FINALIZE_THINKING", "").strip().lower() in {"1", "true", "yes", "on"},
            stream_completions=os.getenv("STREAM_COMPLETIONS", "true").strip().lower() in {"1", "true", "yes", "on"},
            request_timeout=float(os.getenv("REQUEST_TIMEOUT", "120.0")),
            log_path=PROJECT_ROOT / os.getenv("LOG_PATH", "data/logs"),
            sigma_rules_path=PROJECT_ROOT / os.getenv("SIGMA_RULES_PATH", "data/sigma_rules"),
            max_steps=int(os.getenv("MAX_STEPS", str(DEFAULT_MAX_STEPS))),
            sigma_alert_limit=int(os.getenv("SIGMA_ALERT_LIMIT", str(DEFAULT_SIGMA_ALERT_LIMIT))),
        )
