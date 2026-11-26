import json
from pathlib import Path

from pydantic import SecretStr

from src.config import Settings


def record(log_id, timestamp="2025-01-01T00:02:00Z", **fields):
    return {
        "log_id": log_id, "host": "host-a", "timestamp": timestamp,
        "raw_msg": "sample", **fields,
    }


def write_logs(directory, rows):
    path = Path(directory) / "sample.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return path


def settings(directory, **overrides):
    return Settings(
        base_url="", api_key=SecretStr(""), model_name="offline",
        log_path=Path(directory), sigma_rules_path=Path(directory), max_steps=5, **overrides,
    )
