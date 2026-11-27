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


def node(row, index=1, **overrides):
    return {
        "step_index": index, "stage": row.get("process_name", "observed"),
        "timestamp": row["timestamp"], "host": row["host"],
        "description": "Observed in the cited record.", "supporting_log_ids": [row["log_id"]],
        "confidence": "high", "tactic_id": "TA0002", **overrides,
    }


def report_data(timeline):
    return {
        "incident_summary": "Observed activity", "timeline": timeline,
        "affected_hosts": list(dict.fromkeys(entry["host"] for entry in timeline)),
        "unverified_hypotheses": [],
    }


def completion(content=None, *, tool_calls=None):
    from types import SimpleNamespace

    from openai.types import CompletionUsage
    from openai.types.chat import ChatCompletionMessage

    return SimpleNamespace(
        choices=[SimpleNamespace(message=ChatCompletionMessage(
            role="assistant", content=content, tool_calls=tool_calls,
        ))],
        usage=CompletionUsage(prompt_tokens=20, completion_tokens=10, total_tokens=30),
    )
